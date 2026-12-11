//! Minimal, two-threaded, crash-point-blind receipt signer. The local
//! gateway (Stage 4) forwards complete requests; no outcome or wallet RPC
//! is available to this process. See README for the wire contract.
mod clock;
mod ingress;
mod journal;
mod protocol;
use clock::{Anchor, Sample};
use journal::{Event, Journal, Record};
use protocol::*;
use secp256k1::SecretKey;
use serde::Deserialize;
use serde_json::{json, Value};
use shansak_crash::execution::{multiplier_at_ms, valid_target, MAX_ELAPSED_MS, RULES_DESCRIPTOR};
use std::{
    collections::HashMap,
    env, fs,
    io::Write,
    os::unix::{
        fs::{FileTypeExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    time::{Duration, Instant},
};

const MAX_FRAME: u64 = 16_384;
const GRACE_MS: u64 = 3_000;
const RETENTION_MS: u64 = 600_000;
const BEFORE_START: u8 = 1;
const BELOW_FLOOR: u8 = 2;
const DUPLICATE: u8 = 3;
const ROUND_CLOSED: u8 = 4;
fn required(name: &str) -> Result<String> {
    env::var(name).map_err(|_| format!("missing {name}"))
}
fn number(name: &str) -> Result<u64> {
    required(name)?
        .parse()
        .map_err(|_| format!("invalid {name}"))
}
fn optional_number(name: &str, default: u64) -> Result<u64> {
    match env::var(name) {
        Ok(v) => v.parse().map_err(|_| format!("invalid {name}")),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(_) => Err(format!("invalid {name}")),
    }
}
fn key() -> Result<SecretKey> {
    let s = fs::read_to_string(required("CRASH_WITNESS_KEY_FILE")?).map_err(|e| e.to_string())?;
    SecretKey::from_slice(&parse::<32>(s.trim())?).map_err(|_| "invalid timing key".into())
}
struct Config {
    domain: Hash,
    rules: Hash,
    keeper: Address,
    timing: Address,
    genesis: u64,
    period: u64,
    admission_buffer: u64,
    launch_buffer: u64,
    max_drift: u64,
    max_admissions: usize,
    boot: String,
}
impl Config {
    fn load(sk: &SecretKey) -> Result<Self> {
        let c = Self {
            domain: domain(
                number("CHAIN_ID")?,
                parse(&required("SHANSAK_GAME_DISPUTE_ADDRESS")?)?,
            ),
            rules: parse(&required("CRASH_WITNESS_RULES_HASH")?)?,
            keeper: parse(&required("CRASH_WITNESS_KEEPER_ADDRESS")?)?,
            timing: signer(sk),
            genesis: number("DRAND_GENESIS_TIME")?,
            period: number("DRAND_PERIOD_SECONDS")?,
            admission_buffer: number("CRASH_ADMISSION_BUFFER_MS")?,
            launch_buffer: number("CRASH_LAUNCH_BUFFER_MS")?,
            max_drift: optional_number("CRASH_WITNESS_MAX_DRIFT_MS", 500)?,
            max_admissions: usize::try_from(optional_number("CRASH_WITNESS_MAX_ADMISSIONS", 4096)?)
                .map_err(|_| "invalid admission limit")?,
            boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map_err(|e| e.to_string())?
                .trim()
                .to_owned(),
        };
        // Recompute the immutable rule profile using the same ABI words as Solidity.
        // This is public configuration, not beacon retrieval or outcome calculation.
        let chain_hash = parse::<32>(&required("DRAND_CHAIN_HASH")?)?;
        let public_key = parse::<96>(&required("DRAND_PUBLIC_KEY")?)?;
        let scheme = required("DRAND_SCHEME")?;
        let mut profile = Vec::with_capacity(256);
        for w in [
            hash(RULES_DESCRIPTOR),
            chain_hash,
            hash(public_key),
            hash(&scheme),
            word(c.genesis),
            word(c.period),
            word(c.admission_buffer),
            word(c.launch_buffer),
        ] {
            profile.extend_from_slice(&w);
        }
        if hash(profile) != c.rules || scheme != "bls-unchained-g1-rfc9380" {
            return Err("configured rule profile does not match registered rules hash".into());
        }
        if c.keeper == c.timing
            || c.keeper == [0; 20]
            || c.rules == [0; 32]
            || c.genesis == 0
            || c.period == 0
            || c.admission_buffer == 0
            || c.launch_buffer == 0
            || c.max_drift == 0
            || c.max_admissions == 0
        {
            return Err("invalid witness configuration".into());
        }
        Ok(c)
    }
    fn validate_admission(&self, a: &Admission) -> Result<Hash> {
        let h = &a.header;
        let hd = h.digest(self.domain)?;
        let beacon = h
            .drand_round
            .checked_sub(1)
            .and_then(|r| r.checked_mul(self.period))
            .and_then(|r| r.checked_add(self.genesis))
            .and_then(|r| r.checked_mul(1000))
            .ok_or("invalid beacon schedule")?;
        if h.round_id == 0
            || parse::<32>(&h.rules_hash)? != self.rules
            || parse::<32>(&h.server_commitment)? == [0; 32]
            || parse::<20>(&h.timing_signer)? != self.timing
            || Some(h.bet_close_ms) != beacon.checked_sub(self.admission_buffer)
            || Some(h.flight_start_ms) != beacon.checked_add(self.launch_buffer)
            || h.flight_start_ms
                .checked_add(MAX_ELAPSED_MS as u64 + GRACE_MS + RETENTION_MS)
                .is_none()
        {
            return Err("header does not match configured rules".into());
        }
        let player = parse::<20>(&a.player_key)?;
        if player == [0; 20]
            || player == self.timing
            || player == self.keeper
            || parse::<32>(&a.intent_hash)? == [0; 32]
            || parse::<32>(&a.acceptance_hash)? == [0; 32]
        {
            return Err("invalid admission identity".into());
        }
        if recover(hd, &a.header_signature)? != self.keeper
            || recover(a.digest(self.domain)?, &a.admission_signature)? != self.keeper
        {
            return Err("invalid keeper signature".into());
        }
        Ok(hd)
    }
}
#[derive(Clone)]
struct Entry {
    admission: Admission,
    anchor: Anchor,
    header_hash: Hash,
    accepted: Option<SignedReceipt>,
}
impl Entry {
    fn end(&self) -> u64 {
        self.admission.header.flight_start_ms + MAX_ELAPSED_MS as u64 + GRACE_MS
    }
    fn retain(&self, now: u64) -> bool {
        now <= self.end() + RETENTION_MS
    }
    fn request_hash(&self, d: Hash, r: &Request, sig: &str) -> Result<Hash> {
        if parse::<32>(&r.intent_hash)? != parse::<32>(&self.admission.intent_hash)?
            || parse::<32>(&r.acceptance_hash)? != parse::<32>(&self.admission.acceptance_hash)?
            || parse::<32>(&r.round_header_hash)? != self.header_hash
            || r.action_seq != 1
            || !valid_target(r.floor_multiplier)
        {
            return Err("request does not match admission".into());
        }
        let digest = r.digest(d)?;
        if recover(digest, sig)? != parse::<20>(&self.admission.player_key)? {
            return Err("invalid player signature".into());
        }
        Ok(digest)
    }
    fn rejection(&self, t: u64, r: &Request) -> Option<u8> {
        if t < self.admission.header.flight_start_ms {
            Some(BEFORE_START)
        } else if t > self.end() {
            Some(ROUND_CLOSED)
        } else if multiplier_at_ms(
            (t - self.admission.header.flight_start_ms).min(u32::MAX as u64) as u32,
        ) < r.floor_multiplier
        {
            Some(BELOW_FLOOR)
        } else {
            None
        }
    }
}
fn restore(
    c: &Config,
    entries: &mut HashMap<Hash, Entry>,
    record: &Record,
    now: u64,
) -> Result<()> {
    match &record.event {
        Event::Admission { admission, anchor } => {
            // Old history remains hash-checked but is not retained in memory.
            let end = admission
                .header
                .flight_start_ms
                .checked_add(MAX_ELAPSED_MS as u64 + GRACE_MS + RETENTION_MS)
                .ok_or("journal timestamp overflow")?;
            if now > end {
                return Ok(());
            }
            let hd = c.validate_admission(admission)?;
            let id = parse(&admission.intent_hash)?;
            if entries.len() >= c.max_admissions || entries.contains_key(&id) {
                return Err("journal admission conflict/capacity".into());
            }
            entries.insert(
                id,
                Entry {
                    admission: admission.clone(),
                    anchor: anchor.clone(),
                    header_hash: hd,
                    accepted: None,
                },
            );
        }
        Event::Receipt { signed } => {
            if signed.receipt.log_seq != record.seq
                || parse::<32>(&signed.receipt.prev_log_hash)? != parse::<32>(&record.prev)?
            {
                return Err("receipt journal link mismatch".into());
            }
            if let Some(e) = entries.get_mut(&parse::<32>(&signed.request.intent_hash)?) {
                let d = e.request_hash(c.domain, &signed.request, &signed.player_signature)?;
                if parse::<32>(&signed.receipt.request_hash)? != d
                    || recover(
                        signed.receipt.digest(c.domain, signed.reason_code)?,
                        &signed.timing_signature,
                    )? != c.timing
                {
                    return Err("invalid journal receipt signature".into());
                }
                if signed.reason_code.is_none() {
                    if e.accepted.is_some()
                        || e.rejection(signed.receipt.receipt_time_ms, &signed.request)
                            .is_some()
                    {
                        return Err("invalid accepted receipt in journal".into());
                    }
                    e.accepted = Some(signed.clone());
                }
            }
        }
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Status,
    Register {
        admission: Admission,
    },
    Cashout {
        request: Request,
        #[serde(rename = "playerSignature")]
        player_signature: String,
    },
    // Private local query. No signing, timestamping or new journal entry.
    RoundHealth {
        #[serde(rename = "roundHeaderHash")]
        round_header_hash: String,
    },
    Observe {
        #[serde(rename = "intentHash")]
        intent_hash: String,
        #[serde(rename = "acceptanceHash")]
        acceptance_hash: String,
        #[serde(rename = "roundHeaderHash")]
        round_header_hash: String,
        #[serde(default)]
        archive: bool,
    },
    Lookup {
        #[serde(rename = "intentHash")]
        intent_hash: String,
        #[serde(rename = "acceptanceHash")]
        acceptance_hash: String,
        #[serde(rename = "roundHeaderHash")]
        round_header_hash: String,
    },
}
struct Service {
    c: Config,
    key: SecretKey,
    journal: Journal,
    entries: HashMap<Hash, Entry>,
}
impl Service {
    fn observe(
        &mut self,
        id: Hash,
        ah: Hash,
        hd: Hash,
        s: &Sample,
        archive: bool,
    ) -> Result<Value> {
        let e = if let Some(e) = self.entries.get(&id) {
            e.clone()
        } else {
            if !archive {
                return Err("unknown or expired admission".into());
            }
            // No historical scan may compete with a current or scheduled intake.
            if self.entries.values().any(|e| {
                match e.anchor.time(&self.c.boot, s, self.c.max_drift) {
                    Ok(t) => t <= e.end(),
                    Err(_) => s.wall_ms <= e.end().saturating_add(self.c.max_drift),
                }
            }) {
                return Err("archive recovery requires idle intake".into());
            }
            let mut found = HashMap::new();
            let c = &self.c;
            self.journal.scan_committed(|r| {
                let relevant = match &r.event {
                    Event::Admission { admission, .. } => {
                        parse::<32>(&admission.intent_hash)? == id
                    }
                    Event::Receipt { signed } => parse::<32>(&signed.request.intent_hash)? == id,
                };
                if relevant {
                    restore(c, &mut found, r, 0)?;
                }
                Ok(())
            })?;
            found
                .remove(&id)
                .ok_or("historical admission unavailable")?
        };
        if ah != parse::<32>(&e.admission.acceptance_hash)? || hd != e.header_hash {
            return Err("observation does not match admission".into());
        }
        let observed = e.anchor.time(&self.c.boot, s, self.c.max_drift).ok();
        let receipt_hash = match &e.accepted {
            Some(r) => r.receipt.digest(self.c.domain, None)?,
            None => [0; 32],
        };
        let digest=observed.map(|t|typed(self.c.domain,struct_hash("CrashWitnessObservation(bytes32 intentHash,bytes32 acceptanceHash,bytes32 roundHeaderHash,uint64 observedAtMs,bytes32 receiptHash,uint64 logSeq,bytes32 logHash)", &[id,ah,hd,word(t),receipt_hash,word(self.journal.seq),self.journal.head])));
        Ok(
            json!({"ok":true,"intentHash":hexstr(id),"acceptanceHash":hexstr(ah),"roundHeaderHash":hexstr(hd),"observedAtMs":observed,"evidence":e.accepted,"receiptHash":hexstr(receipt_hash),"logSeq":self.journal.seq,"logHash":hexstr(self.journal.head),"observationSignature":digest.map(|d|sign(&self.key,d))}),
        )
    }
    fn handle(&mut self, cmd: Command, s: &Sample) -> Result<Value> {
        // Bounded live memory; historical evidence remains in the journal.
        self.entries.retain(|_, e| e.retain(s.wall_ms));
        match cmd {
            Command::Status => {
                let digest = typed(
                    self.c.domain,
                    struct_hash(
                        "CrashWitnessHead(uint64 logSeq,bytes32 logHash)",
                        &[word(self.journal.seq), self.journal.head],
                    ),
                );
                Ok(
                    json!({"ok":true,"timingSigner":hexstr(self.c.timing),"rulesHash":hexstr(self.c.rules),"logSeq":self.journal.seq,"logHash":hexstr(self.journal.head),"headSignature":sign(&self.key,digest),"activeAdmissions":self.entries.len()}),
                )
            }
            Command::Register { admission: a } => {
                let hd = self.c.validate_admission(&a)?;
                let id = parse(&a.intent_hash)?;
                if let Some(e) = self.entries.get(&id) {
                    if e.admission == a {
                        return Ok(
                            json!({"ok":true,"roundHeaderHash":hexstr(hd),"duplicate":true}),
                        );
                    }
                    return Err("conflicting admission".into());
                }
                if self.entries.len() >= self.c.max_admissions {
                    return Err("admission capacity reached".into());
                }
                let mut anchor = Anchor::new(&self.c.boot, s);
                for e in self.entries.values() {
                    if e.admission.header.round_id == a.header.round_id
                        || e.admission.header.drand_round == a.header.drand_round
                    {
                        if e.header_hash != hd {
                            return Err("conflicting shared round header".into());
                        }
                        anchor = e.anchor.clone();
                    }
                }
                let t = anchor.time(&self.c.boot, s, self.c.max_drift)?;
                if t >= a.header.bet_close_ms {
                    return Err("admission cutoff passed".into());
                }
                if a.header.bet_close_ms - t > 60_000 {
                    return Err("admission too far in future".into());
                }
                self.journal.append(Event::Admission {
                    admission: a.clone(),
                    anchor: anchor.clone(),
                })?;
                self.entries.insert(
                    id,
                    Entry {
                        admission: a,
                        anchor,
                        header_hash: hd,
                        accepted: None,
                    },
                );
                Ok(json!({"ok":true,"roundHeaderHash":hexstr(hd),"duplicate":false}))
            }
            Command::RoundHealth { round_header_hash } => {
                let hd = parse::<32>(&round_header_hash)?;
                let mut ids = Vec::new();
                let mut anchor: Option<&Anchor> = None;
                for (id, e) in &self.entries {
                    if e.header_hash != hd {
                        continue;
                    }
                    if let Some(a) = anchor {
                        if a != &e.anchor {
                            return Err("inconsistent round anchors".into());
                        }
                    } else {
                        anchor = Some(&e.anchor);
                    }
                    ids.push(*id);
                }
                ids.sort_unstable();
                let count = ids.len() as u64;
                let mut bytes = Vec::with_capacity(ids.len() * 32);
                for id in ids {
                    bytes.extend_from_slice(&id);
                }
                let set_hash = hash(bytes);
                let observed = anchor
                    .and_then(|a| a.time(&self.c.boot, s, self.c.max_drift).ok())
                    .unwrap_or(0);
                let d=typed(self.c.domain,struct_hash("CrashWitnessRoundHealth(bytes32 roundHeaderHash,uint64 observedAtMs,uint64 registeredCount,bytes32 intentSetHash,uint64 logSeq,bytes32 logHash)", &[hd,word(observed),word(count),set_hash,word(self.journal.seq),self.journal.head]));
                Ok(
                    json!({"ok":true,"roundHeaderHash":hexstr(hd),"observedAtMs":observed,"registeredCount":count,"intentSetHash":hexstr(set_hash),"logSeq":self.journal.seq,"logHash":hexstr(self.journal.head),"healthSignature":sign(&self.key,d)}),
                )
            }
            Command::Observe {
                intent_hash,
                acceptance_hash,
                round_header_hash,
                archive,
            } => self.observe(
                parse(&intent_hash)?,
                parse(&acceptance_hash)?,
                parse(&round_header_hash)?,
                s,
                archive,
            ),
            Command::Lookup {
                intent_hash,
                acceptance_hash,
                round_header_hash,
            } => {
                let id = parse::<32>(&intent_hash)?;
                let ah = parse::<32>(&acceptance_hash)?;
                let hd = parse::<32>(&round_header_hash)?;
                let e = self
                    .entries
                    .get(&id)
                    .ok_or("unknown or expired admission")?;
                if ah != parse::<32>(&e.admission.acceptance_hash)? || hd != e.header_hash {
                    return Err("lookup does not match admission".into());
                }
                // A receipt can be recovered even when the clock anchor is no
                // longer usable. A null observed time is NOT proof of absence.
                let observed = e.anchor.time(&self.c.boot, s, self.c.max_drift).ok();
                Ok(
                    json!({"ok":true,"intentHash":hexstr(id),"acceptanceHash":hexstr(ah),
                    "roundHeaderHash":hexstr(hd),"observedAtMs":observed,
                    "evidence":e.accepted.as_ref()}),
                )
            }
            Command::Cashout {
                request: r,
                player_signature,
            } => {
                let id = parse(&r.intent_hash)?;
                let e = self
                    .entries
                    .get(&id)
                    .ok_or("unknown or expired admission")?;
                let rq = e.request_hash(self.c.domain, &r, &player_signature)?;
                if let Some(old) = &e.accepted {
                    if parse::<32>(&old.receipt.request_hash)? == rq {
                        return Ok(
                            json!({"ok":true,"accepted":true,"duplicate":true,"evidence":old}),
                        );
                    }
                }
                let t = e.anchor.time(&self.c.boot, s, self.c.max_drift)?;
                let reason = if e.accepted.is_some() {
                    Some(DUPLICATE)
                } else {
                    e.rejection(t, &r)
                };
                let receipt = Receipt {
                    request_hash: hexstr(rq),
                    receipt_time_ms: t,
                    log_seq: self.journal.seq.checked_add(1).ok_or("journal exhausted")?,
                    prev_log_hash: hexstr(self.journal.head),
                };
                let timing_signature = sign(&self.key, receipt.digest(self.c.domain, reason)?);
                let signed = SignedReceipt {
                    request: r,
                    player_signature,
                    receipt,
                    timing_signature,
                    reason_code: reason,
                };
                self.journal.append(Event::Receipt {
                    signed: signed.clone(),
                })?;
                if reason.is_none() {
                    self.entries.get_mut(&id).unwrap().accepted = Some(signed.clone());
                }
                Ok(
                    json!({"ok":true,"accepted":reason.is_none(),"duplicate":false,"evidence":signed}),
                )
            }
        }
    }
}
// One ordered state owner signs, stages journal records and commits groups.
// A separate ingress thread keeps capturing arrival timestamps during disk I/O.
const GROUP_MAX: usize = 64;
const GROUP_WINDOW: Duration = Duration::from_micros(750);

fn serve_groups(service: &mut Service, rx: Receiver<ingress::Work>) -> Result<()> {
    while let Ok(first) = rx.recv() {
        let deadline = Instant::now() + GROUP_WINDOW;
        let mut group = vec![first];
        while group.len() < GROUP_MAX {
            // Drain already queued work even if the collection window elapsed.
            if let Ok(work) = rx.try_recv() {
                group.push(work);
                continue;
            }
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                break;
            }
            match rx.recv_timeout(wait) {
                Ok(work) => group.push(work),
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
            }
        }
        #[cfg(feature = "latency-profile")]
        let group_size = group.len();
        #[cfg(feature = "latency-profile")]
        let mut metrics = Vec::with_capacity(group.len());
        let mut replies = Vec::with_capacity(group.len());
        #[cfg(feature = "latency-profile")]
        let initial_seq = service.journal.seq;
        for work in group {
            #[cfg(feature = "latency-profile")]
            let start = Instant::now();
            #[cfg(feature = "latency-profile")]
            {
                service.journal.last_append_us = 0;
            }
            let result = serde_json::from_slice::<Command>(&work.frame)
                .map_err(|e| e.to_string())
                .and_then(|cmd| service.handle(cmd, &work.sample));
            let response = result.unwrap_or_else(|e| json!({"ok":false,"error":e}));
            #[cfg(feature = "latency-profile")]
            metrics.push((
                start.duration_since(work.captured).as_micros() as u64,
                start.elapsed().as_micros() as u64,
                service.journal.last_append_us,
                work.read_us,
                work.captured_mono_ns,
                start,
            ));
            replies.push((work.stream, response));
        }
        // Even a duplicate/status/error response may refer to staged records.
        // Do not write ANY reply until the entire group is durable.
        #[cfg(feature = "latency-profile")]
        let commit_start = Instant::now();
        #[cfg(feature = "latency-profile")]
        {
            service.journal.last_sync_us = 0;
        }
        service.journal.commit()?;
        #[cfg(feature = "latency-profile")]
        let commit_us = commit_start.elapsed().as_micros() as u64;
        #[cfg(feature = "latency-profile")]
        let durable_at = Instant::now();
        #[cfg(feature = "latency-profile")]
        let records = service.journal.seq - initial_seq;
        for (_i, (mut stream, response)) in replies.into_iter().enumerate() {
            #[cfg(feature = "latency-profile")]
            let response = {
                let mut response = response;
                let (queue, handler, append, read, ingress_mono, start) = metrics[_i];
                // Shared commit cost is reported in full per response, not an
                // amortized latency estimate. These unsigned diagnostics are
                // excluded from the journal and signed receipt.
                response["_profile"] = json!({"processingUs":handler+commit_us,
                    "journalAppendUs":append+commit_us,"journalSyncUs":service.journal.last_sync_us,
                    "frameReadUs":read,"queueUs":queue,"handlerUs":handler,
                    "durabilityWaitUs":durable_at.duration_since(start).as_micros() as u64,
                    // Decimal string preserves precision for uptime > 104 days in JS.
                    "ingressMonoNs":ingress_mono.to_string(),"ingressMonoMs":ingress_mono/1_000_000,"groupSize":group_size,"groupRecords":records,
                    "groupEndSeq":service.journal.seq});
                response
            };
            let mut bytes = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
            bytes.push(b'\n');
            // A disconnected client can recover the exact committed receipt.
            // A slow reader must not block the ingress thread.
            if let Err(e) = stream
                .set_nonblocking(false)
                .and_then(|_| stream.set_write_timeout(Some(Duration::from_millis(100))))
                .and_then(|_| stream.write_all(&bytes))
            {
                eprintln!("socket response: {e}");
            }
        }
    }
    Err("ingress stopped".into())
}
fn run() -> Result<()> {
    let sk = key()?;
    if env::args().nth(1).as_deref() == Some("address") {
        println!("{}", hexstr(signer(&sk)));
        return Ok(());
    }
    let c = Config::load(&sk)?;
    let socket = PathBuf::from(required("CRASH_WITNESS_SOCKET")?);
    let journal_path = PathBuf::from(required("CRASH_WITNESS_JOURNAL")?);
    let mut entries = HashMap::new();
    let now = Sample::now()?.wall_ms;
    let journal = Journal::open(&journal_path, |r| restore(&c, &mut entries, r, now))?;
    if let Ok(meta) = fs::symlink_metadata(&socket) {
        if !meta.file_type().is_socket() {
            return Err("socket path is not a Unix socket".into());
        }
        if UnixStream::connect(&socket).is_ok() {
            return Err("socket already in use".into());
        }
        fs::remove_file(&socket).map_err(|e| e.to_string())?;
    }
    // SAFETY: single-threaded startup, before creating the socket.
    unsafe {
        libc::umask(0o077);
    }
    let listener = UnixListener::bind(&socket).map_err(|e| e.to_string())?;
    let mode = match env::var("CRASH_WITNESS_SOCKET_MODE").as_deref() {
        Ok("0660") => 0o660, // Shared group for a separately isolated production gateway.
        Ok("0600") | Err(_) => 0o600,
        _ => return Err("socket mode must be 0600 or 0660".into()),
    };
    fs::set_permissions(&socket, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    eprintln!("Witness listening; signer {}", hexstr(c.timing));
    let mut service = Service {
        c,
        key: sk,
        journal,
        entries,
    };
    let (tx, rx) = mpsc::sync_channel(ingress::QUEUE_CAPACITY);
    std::thread::Builder::new()
        .name("witness-ingress".into())
        .spawn(move || {
            if let Err(e) = ingress::run(listener, tx) {
                eprintln!("ingress: {e}");
            }
        })
        .map_err(|e| e.to_string())?;
    serve_groups(&mut service, rx)
}
fn main() {
    if let Err(e) = run() {
        eprintln!("Witness: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clock_recovery() {
        let a = Anchor::new(
            "boot",
            &Sample {
                mono_ms: 100,
                wall_ms: 1000,
            },
        );
        assert_eq!(
            a.time(
                "boot",
                &Sample {
                    mono_ms: 120,
                    wall_ms: 1021
                },
                5
            )
            .unwrap(),
            1020
        );
        assert!(a
            .time(
                "other",
                &Sample {
                    mono_ms: 120,
                    wall_ms: 1020
                },
                5
            )
            .is_err());
        assert!(a
            .time(
                "boot",
                &Sample {
                    mono_ms: 120,
                    wall_ms: 900
                },
                5
            )
            .is_err());
    }
    #[test]
    fn signature_roundtrip() {
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let digest = hash("test");
        let signature = sign(&key, digest);
        assert_eq!(recover(digest, &signature).unwrap(), signer(&key));
        assert_ne!(recover(hash("wrong"), &signature).unwrap(), signer(&key));
    }
    #[test]
    fn archived_observation_retains_receipt_and_rejects_reboot_clock() {
        let path =
            std::env::temp_dir().join(format!("shansak-witness-archive-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let key = SecretKey::from_slice(&[3; 32]).unwrap();
        let keeper = SecretKey::from_slice(&[1; 32]).unwrap();
        let player = SecretKey::from_slice(&[2; 32]).unwrap();
        let c = Config {
            domain: domain(421614, [4; 20]),
            rules: [5; 32],
            keeper: signer(&keeper),
            timing: signer(&key),
            genesis: 1000,
            period: 3,
            admission_buffer: 1500,
            launch_buffer: 2500,
            max_drift: 500,
            max_admissions: 4096,
            boot: "fixture-boot".into(),
        };
        let id = [6; 32];
        let ah = [7; 32];
        let h = Header {
            round_id: 2,
            rules_hash: hexstr(c.rules),
            server_commitment: hexstr([8; 32]),
            drand_round: 2,
            bet_close_ms: 1001500,
            flight_start_ms: 1005500,
            timing_signer: hexstr(c.timing),
        };
        let hd = h.digest(c.domain).unwrap();
        let mut a = Admission {
            header: h,
            header_signature: sign(&keeper, hd),
            intent_hash: hexstr(id),
            acceptance_hash: hexstr(ah),
            player_key: hexstr(signer(&player)),
            admission_signature: String::new(),
        };
        a.admission_signature = sign(&keeper, a.digest(c.domain).unwrap());
        let journal = Journal::open(&path, |_| Ok(())).unwrap();
        let mut svc = Service {
            c,
            key,
            journal,
            entries: HashMap::new(),
        };
        let start = Sample {
            mono_ms: 100,
            wall_ms: 1001000,
        };
        svc.handle(Command::Register { admission: a }, &start)
            .unwrap();
        let r = Request {
            intent_hash: hexstr(id),
            acceptance_hash: hexstr(ah),
            round_header_hash: hexstr(hd),
            action_seq: 1,
            floor_multiplier: 101,
        };
        let player_signature = sign(&player, r.digest(svc.c.domain).unwrap());
        let now = Sample {
            mono_ms: 4800,
            wall_ms: 1005700,
        };
        let receipt = svc
            .handle(
                Command::Cashout {
                    request: r,
                    player_signature,
                },
                &now,
            )
            .unwrap();
        assert_eq!(receipt["accepted"].as_bool(), Some(true));
        svc.journal.commit().unwrap();
        let old = Sample {
            mono_ms: 900100,
            wall_ms: 1901000,
        };
        svc.entries.retain(|_, e| e.retain(old.wall_ms));
        assert!(svc.entries.is_empty());
        assert!(svc.observe(id, ah, hd, &old, false).is_err());
        let recovered = svc.observe(id, ah, hd, &old, true).unwrap();
        assert_eq!(recovered["evidence"], receipt["evidence"]);
        assert_eq!(recovered["observedAtMs"].as_u64(), Some(old.wall_ms));
        let seq = svc.journal.seq;
        assert_eq!(seq, 2);
        let rh = parse::<32>(recovered["receiptHash"].as_str().unwrap()).unwrap();
        let d=typed(svc.c.domain,struct_hash("CrashWitnessObservation(bytes32 intentHash,bytes32 acceptanceHash,bytes32 roundHeaderHash,uint64 observedAtMs,bytes32 receiptHash,uint64 logSeq,bytes32 logHash)",&[id,ah,hd,word(old.wall_ms),rh,word(seq),svc.journal.head]));
        assert_eq!(
            recover(d, recovered["observationSignature"].as_str().unwrap()).unwrap(),
            svc.c.timing
        );
        svc.c.boot = "other-boot".into();
        let reboot = svc.observe(id, ah, hd, &old, true).unwrap();
        assert!(reboot["observedAtMs"].is_null());
        assert!(reboot["observationSignature"].is_null());
        assert_eq!(reboot["evidence"], receipt["evidence"]);
        drop(svc);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn journal_integrity() {
        let p = std::env::temp_dir().join(format!("shansak-witness-test-{}", std::process::id()));
        let _ = fs::remove_file(&p);
        {
            let mut j = Journal::open(&p, |_| Ok(())).unwrap();
            let signed = SignedReceipt {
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
                    log_seq: 1,
                    prev_log_hash: hexstr([0; 32]),
                },
                timing_signature: "fixture".into(),
                reason_code: Some(1),
            };
            j.append(Event::Receipt { signed }).unwrap();
            j.commit().unwrap();
            assert_eq!(j.seq, 1);
            assert!(Journal::open(&p, |_| Ok(())).is_err());
        }
        assert_eq!(Journal::open(&p, |_| Ok(())).unwrap().seq, 1);
        let mut b = fs::read(&p).unwrap();
        b.pop();
        fs::write(&p, b).unwrap();
        assert!(Journal::open(&p, |_| Ok(())).is_err());
        fs::remove_file(p).unwrap();
    }
}
