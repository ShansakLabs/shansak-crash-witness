//! Bounded, nonblocking local socket reader. It never signs or touches disk.
//! Complete frames are timestamped in observed read order, before enqueueing.
//! This is userspace arrival time, not a kernel packet timestamp.
use crate::{clock::Sample, protocol::Result, MAX_FRAME};
use std::{
    io::{ErrorKind, Read},
    os::{
        fd::AsRawFd,
        unix::net::{UnixListener, UnixStream},
    },
    sync::mpsc::{SyncSender, TrySendError},
    time::{Duration, Instant},
};

pub const QUEUE_CAPACITY: usize = 512;
const MAX_CONNECTIONS: usize = 256;
// Timeout bounds retention of INCOMPLETE requests, not the age of a
// readable complete frame. Local clients can be descheduled on a shared core.
const FRAME_TIMEOUT: Duration = Duration::from_millis(1000);

pub struct Work {
    pub stream: UnixStream,
    pub frame: Vec<u8>,
    pub sample: Sample,
    #[cfg(feature = "latency-profile")]
    pub captured: Instant,
    #[cfg(feature = "latency-profile")]
    pub captured_mono_ns: u64,
    #[cfg(feature = "latency-profile")]
    pub read_us: u64,
}
struct Client {
    stream: UnixStream,
    frame: Vec<u8>,
    opened: Instant,
}

enum FrameRead {
    Complete,
    Pending,
    Drop(&'static str),
}

fn read_frame(c: &mut Client, events: libc::c_short) -> FrameRead {
    // Always drain currently readable data first. In particular, a valid
    // frame queued while the ingress thread was descheduled must not be
    // discarded merely because the incomplete-frame timer elapsed.
    if events != 0 {
        let mut chunk = [0u8; 4096];
        loop {
            match c.stream.read(&mut chunk) {
                Ok(0) => return FrameRead::Drop("closed/incomplete"),
                Ok(n) => {
                    c.frame.extend_from_slice(&chunk[..n]);
                    if c.frame.len() > MAX_FRAME as usize {
                        return FrameRead::Drop("oversized");
                    }
                    if let Some(i) = c.frame.iter().position(|&b| b == b'\n') {
                        c.frame.truncate(i + 1);
                        return FrameRead::Complete;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return FrameRead::Drop("read error"),
            }
        }
    }
    if c.opened.elapsed() >= FRAME_TIMEOUT {
        return FrameRead::Drop("incomplete timeout");
    }
    if events & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return FrameRead::Drop("poll closed");
    }
    FrameRead::Pending
}

// Diagnostics contain no request content or signing identities. Rate-limit
// each category exponentially so overload cannot cause a logging flood.
#[derive(Default)]
struct Drops {
    incomplete: u64,
    invalid: u64,
    capacity: u64,
    queue: u64,
}
fn report_drop(count: &mut u64, reason: &str) {
    *count = count.saturating_add(1);
    if count.is_power_of_two() {
        eprintln!("Witness ingress drop: {reason}; category total={count}");
    }
}

/// One ingress thread handles all connections. Incomplete/oversized frames,
/// expired connections and overload are disconnected without a signed receipt.
/// The gateway can retry the identical signed request. No arrival time is
/// invented for a request that could not be queued.
pub fn run(listener: UnixListener, tx: SyncSender<Work>) -> Result<()> {
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let mut clients: Vec<Client> = Vec::new();
    let mut drops = Drops::default();
    loop {
        let mut fds = Vec::with_capacity(clients.len() + 1);
        fds.push(libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for c in &clients {
            fds.push(libc::pollfd {
                fd: c.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        // SAFETY: fds owns a contiguous writable array for the duration of poll.
        let n = unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                fds.len() as libc::nfds_t,
                if clients.is_empty() { -1 } else { 10 },
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(e.to_string());
        }
        if fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err("listener poll failed".into());
        }
        // Preserve observed read order; do not swap-remove and reorder clients.
        let mut remaining = Vec::with_capacity(clients.len());
        // Sample all complete frames in this poll result before handing any
        // to the signing worker. On a shared core, per-frame enqueueing can
        // otherwise wake the worker while more readable frames await stamps.
        let mut ready = Vec::with_capacity(clients.len());
        for (mut c, fd) in clients.drain(..).zip(fds.iter().skip(1)) {
            match read_frame(&mut c, fd.revents) {
                FrameRead::Pending => {
                    remaining.push(c);
                    continue;
                }
                FrameRead::Drop(reason) => {
                    let counter = if reason == "incomplete timeout" {
                        &mut drops.incomplete
                    } else {
                        &mut drops.invalid
                    };
                    report_drop(counter, reason);
                    continue;
                }
                FrameRead::Complete => {}
            }
            {
                #[cfg(feature = "latency-profile")]
                let (sample, captured_mono_ns) = Sample::now_with_mono_ns()?;
                #[cfg(not(feature = "latency-profile"))]
                let sample = Sample::now()?;
                #[cfg(feature = "latency-profile")]
                let captured = Instant::now();
                let work = Work {
                    stream: c.stream,
                    frame: c.frame,
                    sample,
                    #[cfg(feature = "latency-profile")]
                    captured,
                    #[cfg(feature = "latency-profile")]
                    captured_mono_ns,
                    #[cfg(feature = "latency-profile")]
                    read_us: c.opened.elapsed().as_micros() as u64,
                };
                ready.push(work);
            }
        }
        clients = remaining;
        // Still enqueue the observed order using the existing bounded FIFO.
        // Overload semantics and first-valid-request ordering are unchanged.
        for work in ready {
            match tx.try_send(work) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => report_drop(&mut drops.queue, "worker queue full"),
                Err(TrySendError::Disconnected(_)) => return Err("worker stopped".into()),
            }
        }
        // Limit accepts per iteration so a flood cannot starve readable frames.
        if fds[0].revents & libc::POLLIN != 0 {
            for _ in 0..MAX_CONNECTIONS {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if clients.len() >= MAX_CONNECTIONS {
                            report_drop(&mut drops.capacity, "connection capacity");
                            continue;
                        }
                        stream.set_nonblocking(true).map_err(|e| e.to_string())?;
                        clients.push(Client {
                            stream,
                            frame: Vec::new(),
                            opened: Instant::now(),
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn complete_frame_read_before_expired_incomplete_timeout() {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        let mut client = Client {
            stream,
            frame: Vec::new(),
            opened: Instant::now() - FRAME_TIMEOUT - Duration::from_millis(10),
        };
        peer.write_all(b"{\"op\":\"status\"}\n").unwrap();
        assert!(matches!(
            read_frame(&mut client, libc::POLLIN),
            FrameRead::Complete
        ));
        assert_eq!(client.frame, b"{\"op\":\"status\"}\n");
    }

    #[test]
    fn incomplete_frame_still_expires() {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        let mut client = Client {
            stream,
            frame: Vec::new(),
            opened: Instant::now(),
        };
        peer.write_all(b"{").unwrap();
        assert!(matches!(
            read_frame(&mut client, libc::POLLIN),
            FrameRead::Pending
        ));
        client.opened = Instant::now() - FRAME_TIMEOUT - Duration::from_millis(10);
        assert!(matches!(
            read_frame(&mut client, 0),
            FrameRead::Drop("incomplete timeout")
        ));
    }
}
