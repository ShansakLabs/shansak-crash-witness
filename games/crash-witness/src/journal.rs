//! Private durable JSON-lines journal. Each entry commits to its predecessor.
//! No acknowledgement is sent before sync_data succeeds. A damaged/truncated
//! journal fails startup rather than silently discarding possibly issued evidence.
use crate::{clock::Anchor, protocol::*};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Admission {
        admission: Admission,
        anchor: Anchor,
    },
    Receipt {
        signed: SignedReceipt,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub seq: u64,
    pub prev: String,
    pub event: Event,
    pub hash: String,
}
impl Record {
    fn digest(&self) -> Result<Hash> {
        let bytes =
            serde_json::to_vec(&("SHANSAK_WITNESS_LOG_V1", self.seq, &self.prev, &self.event))
                .map_err(|e| e.to_string())?;
        Ok(hash(bytes))
    }
}
pub struct Journal {
    file: File,
    path: PathBuf,
    pub seq: u64,
    pub head: Hash,
    pub poisoned: bool,
    pending: Vec<u8>,
    // These counters exist only in the instrumented build and never enter a signed record.
    #[cfg(feature = "latency-profile")]
    pub last_append_us: u64,
    #[cfg(feature = "latency-profile")]
    pub last_sync_us: u64,
}
impl Journal {
    pub fn open(path: &Path, mut replay: impl FnMut(&Record) -> Result<()>) -> Result<Self> {
        let existed = path.exists();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| e.to_string())?;
        file.try_lock_exclusive()
            .map_err(|e| format!("journal lock: {e}"))?;
        if !existed {
            file.sync_all().map_err(|e| e.to_string())?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            File::open(parent)
                .and_then(|d| d.sync_all())
                .map_err(|e| e.to_string())?;
        }
        let mut seq = 0u64;
        let mut head = [0; 32];
        let mut reader = BufReader::new(&file);
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
                break;
            }
            if !line.ends_with('\n') {
                return Err("incomplete journal tail".into());
            }
            let r: Record = serde_json::from_str(&line).map_err(|e| e.to_string())?;
            if Some(r.seq) != seq.checked_add(1)
                || parse::<32>(&r.prev)? != head
                || parse::<32>(&r.hash)? != r.digest()?
            {
                return Err("journal sequence/hash mismatch".into());
            }
            replay(&r)?;
            seq = r.seq;
            head = parse(&r.hash)?;
        }
        drop(reader);
        Ok(Self {
            file,
            path: path.to_path_buf(),
            seq,
            head,
            poisoned: false,
            pending: Vec::new(),
            #[cfg(feature = "latency-profile")]
            last_append_us: 0,
            #[cfg(feature = "latency-profile")]
            last_sync_us: 0,
        })
    }
    /// Recover a verified committed prefix for exceptional historical queries.
    /// Call only while no live intake is open. Do not retain historical records
    /// in memory or silently scan an unbounded production journal.
    pub fn scan_committed(&mut self, mut replay: impl FnMut(&Record) -> Result<()>) -> Result<()> {
        self.commit()?;
        let file = File::open(&self.path).map_err(|e| e.to_string())?;
        if file.metadata().map_err(|e| e.to_string())?.len() > 64 * 1024 * 1024 {
            return Err(
                "historical journal exceeds bounded recovery scan; maintenance required".into(),
            );
        }
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut seq = 0u64;
        let mut head = [0; 32];
        loop {
            line.clear();
            if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
                break;
            }
            if !line.ends_with('\n') {
                return Err("incomplete journal tail".into());
            }
            let r: Record = serde_json::from_str(&line).map_err(|e| e.to_string())?;
            if Some(r.seq) != seq.checked_add(1)
                || parse::<32>(&r.prev)? != head
                || parse::<32>(&r.hash)? != r.digest()?
            {
                return Err("journal sequence/hash mismatch".into());
            }
            replay(&r)?;
            seq = r.seq;
            head = parse(&r.hash)?;
        }
        if seq != self.seq || head != self.head {
            return Err("journal head changed".into());
        }
        Ok(())
    }
    pub fn append(&mut self, event: Event) -> Result<()> {
        #[cfg(feature = "latency-profile")]
        let append_start = std::time::Instant::now();
        if self.poisoned {
            return Err("journal unavailable".into());
        }
        let mut r = Record {
            seq: self.seq.checked_add(1).ok_or("journal exhausted")?,
            prev: hexstr(self.head),
            event,
            hash: String::new(),
        };
        let h = r.digest()?;
        r.hash = hexstr(h);
        let mut line = serde_json::to_vec(&r).map_err(|e| e.to_string())?;
        line.push(b'\n');
        // Staged records extend the logical chain in order. Only the worker
        // owns this state, and no response may leave until commit succeeds.
        self.pending.extend_from_slice(&line);
        self.seq = r.seq;
        self.head = h;
        #[cfg(feature = "latency-profile")]
        {
            self.last_append_us = append_start.elapsed().as_micros() as u64;
        }
        Ok(())
    }
    /// Append the entire batch and make it durable. Any write/sync failure is
    /// fatal: no success reply from this group may be returned. Startup still
    /// refuses a torn tail, rather than silently deleting issued evidence.
    pub fn commit(&mut self) -> Result<()> {
        if self.poisoned {
            return Err("journal unavailable".into());
        }
        if self.pending.is_empty() {
            return Ok(());
        }
        let result = self.file.write_all(&self.pending).and_then(|_| {
            #[cfg(feature = "latency-profile")]
            let started = std::time::Instant::now();
            let result = self.file.sync_data();
            #[cfg(feature = "latency-profile")]
            {
                self.last_sync_us = started.elapsed().as_micros() as u64;
            }
            result
        });
        if let Err(e) = result {
            self.poisoned = true;
            return Err(format!("journal commit failed: {e}"));
        }
        self.pending.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(seq: u64, prev: Hash) -> Event {
        Event::Receipt {
            signed: SignedReceipt {
                request: Request {
                    intent_hash: hexstr([1; 32]),
                    acceptance_hash: hexstr([2; 32]),
                    round_header_hash: hexstr([3; 32]),
                    action_seq: 1,
                    floor_multiplier: 101,
                },
                player_signature: "fixture".into(),
                receipt: Receipt {
                    request_hash: hexstr([4; 32]),
                    receipt_time_ms: 1,
                    log_seq: seq,
                    prev_log_hash: hexstr(prev),
                },
                timing_signature: "fixture".into(),
                reason_code: Some(1),
            },
        }
    }

    #[test]
    fn grouped_commit_and_replay() {
        let path =
            std::env::temp_dir().join(format!("shansak-witness-group-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let head;
        {
            let mut j = Journal::open(&path, |_| Ok(())).unwrap();
            j.append(fixture(1, j.head)).unwrap();
            j.append(fixture(2, j.head)).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
            j.commit().unwrap();
            head = j.head;
            assert_eq!(j.seq, 2);
        }
        let mut count = 0;
        let j = Journal::open(&path, |r| {
            count += 1;
            assert_eq!(r.seq, count);
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 2);
        assert_eq!(j.head, head);
        drop(j);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn failed_write_poisoned_without_discarding_committed_prefix() {
        let path = std::env::temp_dir().join(format!(
            "shansak-witness-failed-group-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let head;
        {
            let mut j = Journal::open(&path, |_| Ok(())).unwrap();
            j.append(fixture(1, j.head)).unwrap();
            j.commit().unwrap();
            head = j.head;
            j.append(fixture(2, j.head)).unwrap();
            // Inject an actual write error using a read-only descriptor.
            // This tests the journal's failure path, not physical power loss.
            j.file = File::open(&path).unwrap();
            assert!(j.commit().is_err());
            assert!(j.poisoned);
            assert!(j.append(fixture(3, j.head)).is_err());
            assert!(j.commit().is_err());
        }
        let j = Journal::open(&path, |_| Ok(())).unwrap();
        assert_eq!(j.seq, 1);
        assert_eq!(j.head, head);
        drop(j);
        std::fs::remove_file(&path).unwrap();
    }
}
