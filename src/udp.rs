//! UDP test against the cf_speedtest Worker, reached through a Spectrum UDP application.
//!
//! The wire format is described in server/PROTOCOL.md and implemented by
//! server/src/index.ts. Every integer is big-endian. Each packet starts with an
//! 8-byte header: magic "CFSU", version, type, two reserved bytes.
//!
//! One UDP "flow" (local port) is one Worker invocation. A flow starts with
//! HELLO, which returns a random cookie; requests that make the server send a
//! lot (DOWN_REQ) or a variable-size reply (STATS_REQ) must carry that cookie,
//! so the server never sends to an address that has not proven it can receive.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAGIC: u32 = 0x4346_5355; // "CFSU"
const VERSION: u8 = 1;
const HEADER_LEN: usize = 8;

const T_HELLO: u8 = 1;
const T_HELLO_ACK: u8 = 2;
const T_PING: u8 = 3;
const T_PONG: u8 = 4;
const T_DOWN_REQ: u8 = 5;
const T_DOWN_DATA: u8 = 6;
const T_DOWN_DONE: u8 = 7;
const T_UP_DATA: u8 = 8;
const T_STATS_REQ: u8 = 9;
const T_STATS: u8 = 10;
const T_KEEPALIVE: u8 = 11;

// Requests answered without a cookie are padded so no reply is larger than its request
const HELLO_LEN: usize = 64;
const PING_LEN: usize = 32;
const STATS_REQ_LEN: usize = 64;
const DOWN_REQ_LEN: usize = HEADER_LEN + 16 + 4 + 4 + 4 + 2;

/// Datagram payload size for throughput tests. Spectrum drops fragmented
/// datagrams, so this stays well under a 1500-byte path MTU.
pub const PAYLOAD_LEN: usize = 1200;

const HANDSHAKE_TRIES: u32 = 5;
const REPLY_TIMEOUT: Duration = Duration::from_millis(400);
const PING_COUNT: u32 = 50;
const PING_INTERVAL: Duration = Duration::from_millis(20);
const PING_DRAIN: Duration = Duration::from_millis(1000);
const DOWN_REQ_RETRY: Duration = Duration::from_millis(300);
const DOWN_REQ_TRIES: u32 = 6;
const DOWN_GRACE: Duration = Duration::from_secs(3);
const DOWN_DONE_DRAIN: Duration = Duration::from_millis(150);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);
const UP_SETTLE: Duration = Duration::from_millis(400);
const POLL_TIMEOUT: Duration = Duration::from_millis(100);
const SOCKET_BUFFER_BYTES: i32 = 4 * 1024 * 1024;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn header(buf: &mut [u8], kind: u8) {
    buf[0..4].copy_from_slice(&MAGIC.to_be_bytes());
    buf[4] = VERSION;
    buf[5] = kind;
    buf[6] = 0;
    buf[7] = 0;
}

/// Packet type, if `buf` is a well-formed packet of our protocol
fn packet_type(buf: &[u8]) -> Option<u8> {
    if buf.len() < HEADER_LEN || be32(buf, 0) != MAGIC || buf[4] != VERSION {
        return None;
    }
    Some(buf[5])
}

fn be16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

fn be32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(buf[off..off + 4].try_into().unwrap())
}

/// Not cryptographic: only tells our replies and test runs apart
fn pseudo_random_u64() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // splitmix64 finaliser
    let mut z = nanos.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Windows reports an ICMP "port unreachable" from an earlier send as a
/// ConnectionReset on the next recv of a connected UDP socket; it is not fatal.
fn is_transient(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    )
}

/// Limits the server announced in HELLO_ACK
#[derive(Clone, Copy, Debug)]
pub struct ServerLimits {
    pub max_payload: u16,
    pub max_rate_kbps: u32,
    pub max_duration_ms: u32,
}

/// One UDP flow: a connected socket and the cookie the server gave it
pub struct Session {
    sock: UdpSocket,
    cookie: [u8; 16],
    pub limits: ServerLimits,
}

pub fn resolve(server: &str) -> Result<SocketAddr> {
    server
        .to_socket_addrs()
        .map_err(|e| format!("Couldn't resolve UDP server '{server}': {e}"))?
        .next()
        .ok_or_else(|| format!("UDP server '{server}' resolved to no addresses").into())
}

impl Session {
    pub fn open(addr: SocketAddr) -> Result<Session> {
        let bind: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let sock = UdpSocket::bind(bind)?;
        sock.connect(addr)?;
        // Best effort: a bigger buffer keeps the OS from dropping bursts while we read
        sockopt::set_buffers(&sock, SOCKET_BUFFER_BYTES);

        let nonce = pseudo_random_u64().to_be_bytes();
        let mut hello = [0u8; HELLO_LEN];
        header(&mut hello, T_HELLO);
        hello[8..16].copy_from_slice(&nonce);

        let mut buf = [0u8; 2048];
        for _ in 0..HANDSHAKE_TRIES {
            sock.send(&hello)?;
            let deadline = Instant::now() + REPLY_TIMEOUT;
            while let Some(left) = deadline.checked_duration_since(Instant::now()) {
                sock.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
                let n = match sock.recv(&mut buf) {
                    Ok(n) => n,
                    Err(e) if is_transient(&e) => continue,
                    Err(e) => return Err(e.into()),
                };
                let pkt = &buf[..n];
                if packet_type(pkt) != Some(T_HELLO_ACK) || n < 44 || pkt[8..16] != nonce {
                    continue;
                }
                let mut cookie = [0u8; 16];
                cookie.copy_from_slice(&pkt[16..32]);
                let limits = ServerLimits {
                    max_payload: be16(pkt, 32),
                    max_rate_kbps: be32(pkt, 36),
                    max_duration_ms: be32(pkt, 40),
                };
                return Ok(Session {
                    sock,
                    cookie,
                    limits,
                });
            }
        }
        Err(format!(
            "No reply from UDP server {addr} after {HANDSHAKE_TRIES} tries \
             (UDP may be blocked on this network)"
        )
        .into())
    }

    /// Ask the server for its counters for this flow. `test_id` selects the upload run.
    fn stats(&self, test_id: u32) -> Result<ServerStats> {
        let mut req = [0u8; STATS_REQ_LEN];
        header(&mut req, T_STATS_REQ);
        req[8..24].copy_from_slice(&self.cookie);
        req[24..28].copy_from_slice(&test_id.to_be_bytes());

        let mut buf = [0u8; 2048];
        for _ in 0..HANDSHAKE_TRIES {
            self.sock.send(&req)?;
            let deadline = Instant::now() + REPLY_TIMEOUT;
            while let Some(left) = deadline.checked_duration_since(Instant::now()) {
                self.sock
                    .set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
                let n = match self.sock.recv(&mut buf) {
                    Ok(n) => n,
                    Err(e) if is_transient(&e) => continue,
                    Err(e) => return Err(e.into()),
                };
                let pkt = &buf[..n];
                if packet_type(pkt) != Some(T_STATS) || n < 46 || be32(pkt, 8) != test_id {
                    continue;
                }
                let bin_count = be16(pkt, 44) as usize;
                if n < 46 + bin_count * 4 {
                    continue;
                }
                return Ok(ServerStats {
                    ping_rx: be32(pkt, 12),
                    up_packets: be32(pkt, 16) as u64,
                    up_reordered: be32(pkt, 40) as u64,
                    up_bins: (0..bin_count).map(|i| be32(pkt, 46 + i * 4)).collect(),
                });
            }
        }
        Err("UDP server did not answer the stats request".into())
    }
}

struct ServerStats {
    ping_rx: u32,
    up_packets: u64,
    up_reordered: u64,
    /// Bytes received in each second of the upload, from the first packet
    up_bins: Vec<u32>,
}

/// Latency and loss from a train of small probes
#[derive(Clone, Debug, Default)]
pub struct PingResult {
    pub sent: u32,
    pub received: u32,
    /// How many probes reached the server; None if it didn't answer the stats request
    pub server_received: Option<u32>,
    /// Round-trip times of answered probes, in send order
    pub rtts: Vec<Duration>,
}

impl PingResult {
    pub fn min_rtt(&self) -> Option<Duration> {
        self.rtts.iter().min().copied()
    }

    pub fn loss_pct(&self) -> f64 {
        pct(
            self.sent.saturating_sub(self.received) as u64,
            self.sent as u64,
        )
    }

    /// Probes lost on the way to the server
    pub fn up_loss_pct(&self) -> Option<f64> {
        self.server_received
            .map(|s| pct(self.sent.saturating_sub(s) as u64, self.sent as u64))
    }

    /// Replies lost on the way back
    pub fn down_loss_pct(&self) -> Option<f64> {
        self.server_received
            .map(|s| pct(s.saturating_sub(self.received) as u64, s as u64))
    }
}

fn pct(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 * 100.0 / whole as f64
    }
}

pub fn ping_test(session: &Session) -> Result<PingResult> {
    let sock = &session.sock;
    let count = PING_COUNT as usize;
    let mut send_times: Vec<Option<Instant>> = vec![None; count];
    let mut rtts: Vec<Option<Duration>> = vec![None; count];
    let mut received = 0u32;
    let mut sent = 0usize;
    let start = Instant::now();
    let mut next_send = start;
    let mut buf = [0u8; 2048];

    loop {
        let now = Instant::now();
        if sent < count && now >= next_send {
            let mut ping = [0u8; PING_LEN];
            header(&mut ping, T_PING);
            ping[8..12].copy_from_slice(&(sent as u32).to_be_bytes());
            let ts = now.duration_since(start).as_nanos() as u64;
            ping[12..20].copy_from_slice(&ts.to_be_bytes());
            match sock.send(&ping) {
                Ok(_) => {}
                Err(e) if is_transient(&e) => {}
                Err(e) => return Err(e.into()),
            }
            send_times[sent] = Some(now);
            sent += 1;
            next_send += PING_INTERVAL;
            continue;
        }

        let deadline = if sent < count {
            next_send
        } else {
            next_send + PING_DRAIN
        };
        if sent == count && (now >= deadline || received as usize == count) {
            break;
        }

        let wait = deadline.saturating_duration_since(now);
        sock.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if is_transient(&e) => continue,
            Err(e) => return Err(e.into()),
        };
        let at = Instant::now();
        let pkt = &buf[..n];
        if packet_type(pkt) != Some(T_PONG) || n < 24 {
            continue;
        }
        let seq = be32(pkt, 8) as usize;
        if seq >= count || rtts[seq].is_some() {
            continue; // unknown or duplicate
        }
        if let Some(sent_at) = send_times[seq] {
            rtts[seq] = Some(at.duration_since(sent_at));
            received += 1;
        }
    }

    let server_received = session.stats(0).ok().map(|s| s.ping_rx);
    Ok(PingResult {
        sent: sent as u32,
        received,
        server_received,
        rtts: rtts.into_iter().flatten().collect(),
    })
}

/// Result of a UDP throughput test in one direction, all streams combined
#[derive(Clone, Debug, Default)]
pub struct UdpThroughput {
    /// Bytes received in each second of the test
    pub samples: Vec<usize>,
    /// Rate the client asked for, in bytes per second
    pub packets_sent: u64,
    pub packets_received: u64,
    pub reordered: u64,
    /// True when some stream's sent count had to be estimated (its DOWN_DONE was lost)
    pub sent_estimated: bool,
}

impl UdpThroughput {
    pub fn loss_pct(&self) -> f64 {
        pct(
            self.packets_sent.saturating_sub(self.packets_received),
            self.packets_sent,
        )
    }
}

struct DownStream {
    received: u64,
    reordered: u64,
    server_sent: Option<u64>,
    expected: u64,
}

fn download_stream(
    session: &Session,
    test_id: u32,
    rate_kbps: u32,
    duration: Duration,
    total_bytes: &AtomicUsize,
    exit: &AtomicBool,
) -> Result<DownStream> {
    let sock = &session.sock;
    let payload = (PAYLOAD_LEN as u16).min(session.limits.max_payload);
    let duration_ms = duration.as_millis() as u32;
    let expected = rate_kbps as u64 * 1000 / 8 * duration_ms as u64 / 1000 / payload as u64;

    let mut req = [0u8; DOWN_REQ_LEN];
    header(&mut req, T_DOWN_REQ);
    req[8..24].copy_from_slice(&session.cookie);
    req[24..28].copy_from_slice(&test_id.to_be_bytes());
    req[28..32].copy_from_slice(&rate_kbps.to_be_bytes());
    req[32..36].copy_from_slice(&duration_ms.to_be_bytes());
    req[36..38].copy_from_slice(&payload.to_be_bytes());

    let mut keepalive = [0u8; HEADER_LEN];
    header(&mut keepalive, T_KEEPALIVE);

    // One bit per sequence number, grown as packets arrive, to spot duplicates
    let mut seen: Vec<u64> = Vec::new();
    let mut received = 0u64;
    let mut reordered = 0u64;
    let mut max_seq: Option<u32> = None;
    let mut server_sent = None;
    let mut done_at: Option<Instant> = None;

    let start = Instant::now();
    let hard_stop = start + duration + DOWN_GRACE;
    let mut req_tries = 0u32;
    let mut last_req = start - DOWN_REQ_RETRY;
    let mut last_keepalive = start;
    let mut buf = [0u8; 2048];
    sock.set_read_timeout(Some(POLL_TIMEOUT))?;

    loop {
        let now = Instant::now();
        if exit.load(Ordering::Relaxed) || now >= hard_stop {
            break;
        }
        if done_at.is_some_and(|t| now.duration_since(t) >= DOWN_DONE_DRAIN) {
            break;
        }
        if received == 0 && now.duration_since(last_req) >= DOWN_REQ_RETRY {
            if req_tries >= DOWN_REQ_TRIES {
                return Err("UDP server did not start the download test".into());
            }
            sock.send(&req)?;
            req_tries += 1;
            last_req = now;
        }
        if now.duration_since(last_keepalive) >= KEEPALIVE_INTERVAL {
            // Spectrum ends a flow when the client goes quiet; keep it open
            let _ = sock.send(&keepalive);
            last_keepalive = now;
        }

        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if is_transient(&e) => continue,
            Err(e) => return Err(e.into()),
        };
        let pkt = &buf[..n];
        match packet_type(pkt) {
            Some(T_DOWN_DATA) if n >= 20 && be32(pkt, 8) == test_id => {
                let seq = be32(pkt, 12);
                if seq as u64 > expected * 2 + 4096 {
                    continue; // far outside this test; don't grow the bitmap for it
                }
                let (word, bit) = ((seq / 64) as usize, seq % 64);
                if seen.len() <= word {
                    seen.resize(word + 1, 0);
                }
                if seen[word] & (1 << bit) != 0 {
                    continue; // duplicate
                }
                seen[word] |= 1 << bit;
                if max_seq.is_some_and(|m| seq < m) {
                    reordered += 1;
                }
                max_seq = Some(max_seq.map_or(seq, |m| m.max(seq)));
                received += 1;
                total_bytes.fetch_add(n, Ordering::Relaxed);
            }
            Some(T_DOWN_DONE) if n >= 20 && be32(pkt, 8) == test_id && server_sent.is_none() => {
                server_sent = Some(be32(pkt, 12) as u64);
                done_at = Some(Instant::now());
            }
            _ => {}
        }
    }

    Ok(DownStream {
        received,
        reordered,
        server_sent,
        expected,
    })
}

struct UpStream {
    sent: u64,
    stats: Option<ServerStats>,
}

fn upload_stream(
    session: &Session,
    test_id: u32,
    rate_kbps: u32,
    duration: Duration,
    total_sent: &AtomicUsize,
    exit: &AtomicBool,
) -> Result<UpStream> {
    let sock = &session.sock;
    let payload = PAYLOAD_LEN.min(session.limits.max_payload as usize);
    let packets_per_sec = rate_kbps as f64 * 1000.0 / 8.0 / payload as f64;

    let mut pkt = vec![0u8; payload];
    header(&mut pkt, T_UP_DATA);
    pkt[8..12].copy_from_slice(&test_id.to_be_bytes());

    let start = Instant::now();
    let mut sent = 0u64;
    loop {
        let elapsed = start.elapsed();
        if elapsed >= duration || exit.load(Ordering::Relaxed) {
            break;
        }
        // Send what is due by now, plus one, then sleep briefly
        let due = (elapsed.as_secs_f64() * packets_per_sec) as u64 + 1;
        while sent < due {
            pkt[12..16].copy_from_slice(&(sent as u32).to_be_bytes());
            match sock.send(&pkt) {
                Ok(_) => {}
                // The local send buffer is full: the OS dropped this one, the
                // server will count it as lost
                Err(e) if is_transient(&e) || e.raw_os_error() == Some(sockopt::ENOBUFS) => {}
                Err(e) => return Err(e.into()),
            }
            sent += 1;
            total_sent.fetch_add(payload, Ordering::Relaxed);
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    // Let the last packets land, then ask what arrived
    std::thread::sleep(UP_SETTLE);
    let stats = session.stats(test_id).ok();
    Ok(UpStream { sent, stats })
}

#[derive(Clone, Debug, Default)]
pub struct UdpReport {
    pub ping: PingResult,
    pub download: Option<UdpThroughput>,
    pub upload: Option<UdpThroughput>,
}

/// Per-stream rate in kbit/s, clamped to what the server allows
fn per_stream_kbps(total_bps: u64, streams: u32, limits: &ServerLimits) -> u32 {
    let per = total_bps / streams.max(1) as u64 / 1000;
    per.clamp(1, limits.max_rate_kbps as u64) as u32
}

/// Print one line per second for `label` until every thread in `handles` has
/// finished, and return the per-second byte counts
fn sample_until_done<T>(
    label: &str,
    counter: &AtomicUsize,
    handles: &[std::thread::JoinHandle<T>],
    quiet: bool,
    on_sample: Option<&(dyn Fn(usize) + Send + Sync)>,
) -> Vec<usize> {
    let mut samples = vec![];
    let mut last = 0usize;
    loop {
        let tick = Instant::now() + Duration::from_secs(1);
        while Instant::now() < tick && !handles.iter().all(|h| h.is_finished()) {
            std::thread::sleep(Duration::from_millis(20));
        }
        if handles.iter().all(|h| h.is_finished()) {
            break;
        }
        let now = counter.load(Ordering::Relaxed);
        let diff = now.saturating_sub(last);
        last = now;
        samples.push(diff);
        if let Some(f) = on_sample {
            f(diff);
        }
        if !quiet {
            let (bytes, bits) = crate::get_appropriate_byte_unit(diff as u64);
            println!("{label:<10}{bits:>12}it/s       ({bytes:>10}/s)");
        }
    }
    samples
}

/// Which way the data flows in a throughput test
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Download,
    Upload,
}

// Rate search: start low and double the target every step until the network
// starts dropping packets, or stops delivering what we ask for.
const SEARCH_START_BPS: u64 = 10_000_000;
const SEARCH_MAX_BPS: u64 = 10_000_000_000;
const SEARCH_STEP: Duration = Duration::from_secs(1);
/// A step counts as clean below this much loss...
const SEARCH_MAX_LOSS_PCT: f64 = 1.5;
/// ...and when at least this share of the target arrived
const SEARCH_MIN_DELIVERED: f64 = 0.85;
/// The final test runs a little under the rate the search found
const SEARCH_HEADROOM: f64 = 0.9;
/// What one Worker flow handles comfortably to start with. A flow receives
/// less than it sends, so upload starts with more flows; the search adds more
/// whenever loss might be the flows' fault rather than the path's.
const DOWN_PER_FLOW_BPS: u64 = 40_000_000;
const UP_PER_FLOW_BPS: u64 = 8_000_000;
const MIN_PER_FLOW_BPS: u64 = 1_000_000;
pub const MAX_FLOWS: usize = 64;

impl Direction {
    fn start_per_flow_bps(self) -> u64 {
        match self {
            Direction::Download => DOWN_PER_FLOW_BPS,
            Direction::Upload => UP_PER_FLOW_BPS,
        }
    }
}

/// How many flows to use for a total rate, unless the user fixed it
pub fn flows_for(rate_bps: u64, per_flow_bps: u64, fixed: Option<u32>) -> usize {
    match fixed {
        Some(n) => n.max(1) as usize,
        None => (rate_bps.div_ceil(per_flow_bps.max(1)) as usize).clamp(1, MAX_FLOWS),
    }
}

/// What the rate search found
#[derive(Clone, Copy, Debug)]
pub struct FoundRate {
    pub rate_bps: u64,
    /// Rate per flow the search settled on; pass it to `measure`
    pub per_flow_bps: u64,
}

/// One step of the rate search
#[derive(Clone, Copy, Debug)]
pub struct SearchStep {
    pub target_bps: u64,
    pub delivered_bps: u64,
    pub loss_pct: f64,
    pub flows: usize,
    /// Not clean, but its target will be run again
    pub retry: Retry,
}

/// Whether an unclean step's target is run again, and how
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    No,
    /// Same flows: a single second of loss is often just a burst
    SameFlows,
    /// Loss may come from asking too much of each flow
    MoreFlows,
}

/// Most times one target is run again before it counts as the limit
const MAX_RETRIES_PER_TARGET: u32 = 3;

/// Decide whether to run an unclean step's target again. Every target gets one
/// re-check, so a burst of loss cannot end the search; after that, only while
/// adding flows keeps helping.
pub fn next_retry(retries_so_far: u32, more_flows_possible: bool, flows_helped: bool) -> Retry {
    if retries_so_far >= MAX_RETRIES_PER_TARGET {
        Retry::No
    } else if more_flows_possible && flows_helped {
        Retry::MoreFlows
    } else if retries_so_far == 0 {
        Retry::SameFlows
    } else {
        Retry::No
    }
}

impl SearchStep {
    /// The path kept up: little loss, and nearly all of the target arrived
    pub fn clean(&self) -> bool {
        self.loss_pct < SEARCH_MAX_LOSS_PCT
            && self.delivered_bps as f64 >= self.target_bps as f64 * SEARCH_MIN_DELIVERED
    }
}

/// The rate for the full test, from the search's steps. The first step that
/// wasn't clean shows what the path really carries; without one, the search
/// hit its ceiling and the last target stands.
pub fn rate_from_steps(steps: &[SearchStep]) -> u64 {
    let best_clean = steps
        .iter()
        .filter(|s| s.clean())
        .map(|s| s.target_bps)
        .max()
        .unwrap_or(0);
    match steps.iter().find(|s| !s.clean()) {
        Some(limit) => {
            let carried = (limit.delivered_bps as f64 * SEARCH_HEADROOM) as u64;
            carried.max(best_clean).max(1_000_000)
        }
        None => best_clean.max(SEARCH_START_BPS),
    }
}

/// A UDP speed test over one or more flows. Flows are opened as needed.
pub struct UdpTest {
    addr: SocketAddr,
    sessions: Vec<Arc<Session>>,
    limits: ServerLimits,
    duration: Duration,
    next_id: u32,
    exit: Arc<AtomicBool>,
    /// Open new flows before the next test, instead of reusing old ones
    fresh_flows: bool,
    /// Called with each per-second sample of a full test (not the rate search),
    /// as it is printed, so a Ctrl-C can show the results so far
    pub on_sample: Option<Arc<dyn Fn(usize) + Send + Sync>>,
}

impl UdpTest {
    /// Resolve the server and open the first flow. Fails fast if UDP is blocked.
    pub fn connect(server: &str, duration: Duration) -> Result<UdpTest> {
        let addr = resolve(server)?;
        let first = Session::open(addr)?;
        let limits = first.limits;
        Ok(UdpTest {
            addr,
            sessions: vec![Arc::new(first)],
            limits,
            duration: duration.min(Duration::from_millis(limits.max_duration_ms as u64)),
            next_id: (pseudo_random_u64() as u32) & 0x7fff_ffff,
            exit: Arc::new(AtomicBool::new(false)),
            fresh_flows: false,
            on_sample: None,
        })
    }

    /// Latency, jitter and packet loss from small probes on the first flow
    pub fn ping(&self) -> Result<PingResult> {
        ping_test(&self.sessions[0])
    }

    fn ensure_flows(&mut self, n: usize) -> Result<()> {
        while self.sessions.len() < n {
            self.sessions.push(Arc::new(Session::open(self.addr)?));
        }
        Ok(())
    }

    /// Start the first `n` flows over: Spectrum ends a flow that has been
    /// quiet for a while, and each flow's Worker invocation has a CPU limit.
    fn reopen_flows(&mut self, n: usize) -> Result<()> {
        for i in 0..n.min(self.sessions.len()) {
            self.sessions[i] = Arc::new(Session::open(self.addr)?);
        }
        Ok(())
    }

    fn payload(&self) -> usize {
        PAYLOAD_LEN.min(self.limits.max_payload as usize)
    }

    /// Run one throughput test, starting its flows over and retrying once if
    /// the server has forgotten them. `label` None means print nothing.
    fn run(
        &mut self,
        dir: Direction,
        rate_bps: u64,
        flows: usize,
        duration: Duration,
        label: Option<&str>,
    ) -> Result<UdpThroughput> {
        if std::mem::take(&mut self.fresh_flows) {
            self.reopen_flows(self.sessions.len())?;
        }
        self.ensure_flows(flows)?;
        match self.run_once(dir, rate_bps, flows, duration, label) {
            Ok(t) => Ok(t),
            Err(_) => {
                self.reopen_flows(flows)?;
                self.run_once(dir, rate_bps, flows, duration, label)
            }
        }
    }

    fn run_once(
        &mut self,
        dir: Direction,
        rate_bps: u64,
        flows: usize,
        duration: Duration,
        label: Option<&str>,
    ) -> Result<UdpThroughput> {
        let per_flow = per_stream_kbps(rate_bps, flows as u32, &self.limits);
        let counter = Arc::new(AtomicUsize::new(0));
        // only full tests (which print, so have a label) report their samples
        let on_sample = label.and(self.on_sample.clone());
        let base_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(flows as u32);

        match dir {
            Direction::Download => {
                let handles: Vec<_> = self.sessions[..flows]
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        let (s, counter, exit) =
                            (Arc::clone(s), Arc::clone(&counter), Arc::clone(&self.exit));
                        let id = base_id.wrapping_add(i as u32);
                        std::thread::spawn(move || {
                            download_stream(&s, id, per_flow, duration, &counter, &exit)
                        })
                    })
                    .collect();
                let samples = sample_until_done(
                    label.unwrap_or(""),
                    &counter,
                    &handles,
                    label.is_none(),
                    on_sample.as_deref(),
                );

                let mut result = UdpThroughput {
                    samples,
                    ..Default::default()
                };
                for h in handles {
                    let stream = h.join().map_err(|_| "UDP download thread panicked")??;
                    result.packets_received += stream.received;
                    result.reordered += stream.reordered;
                    match stream.server_sent {
                        Some(sent) => result.packets_sent += sent,
                        None => {
                            result.packets_sent += stream.expected.max(stream.received);
                            result.sent_estimated = true;
                        }
                    }
                }
                Ok(result)
            }
            Direction::Upload => {
                let handles: Vec<_> = self.sessions[..flows]
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        let (s, counter, exit) =
                            (Arc::clone(s), Arc::clone(&counter), Arc::clone(&self.exit));
                        let id = base_id.wrapping_add(i as u32);
                        std::thread::spawn(move || {
                            upload_stream(&s, id, per_flow, duration, &counter, &exit)
                        })
                    })
                    .collect();
                // The live lines show what we send; the result uses what the
                // server reports it received
                sample_until_done(
                    label.unwrap_or(""),
                    &counter,
                    &handles,
                    label.is_none(),
                    on_sample.as_deref(),
                );

                let mut result = UdpThroughput {
                    ..Default::default()
                };
                let mut bins: Vec<usize> = vec![];
                for h in handles {
                    let stream = h.join().map_err(|_| "UDP upload thread panicked")??;
                    result.packets_sent += stream.sent;
                    let stats = stream.stats.ok_or(
                        "UDP server did not report what it received during the upload test",
                    )?;
                    result.packets_received += stats.up_packets;
                    result.reordered += stats.up_reordered;
                    for (i, b) in stats.up_bins.iter().enumerate() {
                        if bins.len() <= i {
                            bins.resize(i + 1, 0);
                        }
                        bins[i] += *b as usize;
                    }
                }
                // The last bin is a partial second; drop it
                if bins.len() > 1 {
                    bins.pop();
                }
                result.samples = bins;
                Ok(result)
            }
        }
    }

    /// Find the highest rate the path carries in `dir`, calling `on_step`
    /// after each step. Returns the rate for the full test, in bits per second.
    pub fn find_rate(
        &mut self,
        dir: Direction,
        fixed_flows: Option<u32>,
        mut on_step: impl FnMut(&SearchStep),
    ) -> Result<FoundRate> {
        // Each flow is one Worker invocation with a CPU limit: start the
        // search on fresh flows rather than ones left over from earlier tests
        self.fresh_flows = true;
        let mut steps = vec![];
        let mut target = SEARCH_START_BPS;
        let mut per_flow = dir.start_per_flow_bps();
        // How often the current target has been run again, and what arrived last time
        let mut retries = 0u32;
        let mut retried_delivered: Option<u64> = None;
        loop {
            let flows = flows_for(target, per_flow, fixed_flows);
            let t = self.run(dir, target, flows, SEARCH_STEP, None)?;
            let delivered_bps = (t.packets_received as f64 * self.payload() as f64 * 8.0
                / SEARCH_STEP.as_secs_f64()) as u64;
            let step = SearchStep {
                target_bps: target,
                delivered_bps,
                loss_pct: t.loss_pct(),
                flows,
                retry: Retry::No,
            };
            if !step.clean() {
                let more_flows_possible = fixed_flows.is_none()
                    && flows < MAX_FLOWS
                    && per_flow / 2 >= MIN_PER_FLOW_BPS
                    && flows_for(target, per_flow / 2, None) > flows;
                // a retry with more flows only counts as helping if more arrived
                let flows_helped =
                    retried_delivered.is_none_or(|prev| delivered_bps as f64 > prev as f64 * 1.1);
                let retry = next_retry(retries, more_flows_possible, flows_helped);
                if retry != Retry::No {
                    on_step(&SearchStep { retry, ..step });
                    if retry == Retry::MoreFlows {
                        per_flow /= 2;
                    }
                    retries += 1;
                    retried_delivered = Some(delivered_bps);
                    continue;
                }
            }
            on_step(&step);
            steps.push(step);
            retries = 0;
            retried_delivered = None;
            if !step.clean() || target >= SEARCH_MAX_BPS {
                break;
            }
            target = (target * 2).min(SEARCH_MAX_BPS);
        }
        Ok(FoundRate {
            rate_bps: rate_from_steps(&steps),
            per_flow_bps: per_flow,
        })
    }

    /// The full test at `rate_bps`, printing one line per second. Without a
    /// search, pass None for `per_flow_bps` to use the direction's default.
    pub fn measure(
        &mut self,
        dir: Direction,
        rate_bps: u64,
        per_flow_bps: Option<u64>,
        fixed_flows: Option<u32>,
        quiet: bool,
    ) -> Result<UdpThroughput> {
        let per_flow = per_flow_bps.unwrap_or(dir.start_per_flow_bps());
        let flows = flows_for(rate_bps, per_flow, fixed_flows);
        let label = match dir {
            Direction::Download => "Download:",
            Direction::Upload => "Upload:",
        };
        let duration = self.duration;
        self.fresh_flows = true;
        self.run(
            dir,
            rate_bps,
            flows,
            duration,
            if quiet { None } else { Some(label) },
        )
    }
}

/// Socket buffer sizes, set through the OS API directly so we need no extra crates
mod sockopt {
    use std::net::UdpSocket;

    #[cfg(windows)]
    pub const ENOBUFS: i32 = 10055; // WSAENOBUFS
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const ENOBUFS: i32 = 105;
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    pub const ENOBUFS: i32 = 132;
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "illumos",
        target_os = "solaris"
    )))]
    pub const ENOBUFS: i32 = 55; // macOS and the BSDs

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const OPTS: (i32, i32, i32) = (1, 8, 7); // SOL_SOCKET, SO_RCVBUF, SO_SNDBUF
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "illumos",
        target_os = "solaris",
        windows
    ))]
    const OPTS: (i32, i32, i32) = (0xffff, 0x1002, 0x1001);

    #[cfg(unix)]
    pub fn set_buffers(sock: &UdpSocket, bytes: i32) {
        use std::os::fd::AsRawFd;
        unsafe extern "C" {
            fn setsockopt(
                fd: i32,
                level: i32,
                name: i32,
                value: *const std::ffi::c_void,
                len: u32,
            ) -> i32;
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "illumos",
            target_os = "solaris"
        ))]
        {
            let (level, rcv, snd) = OPTS;
            for name in [rcv, snd] {
                // SAFETY: valid fd, pointer to a live i32 and its exact size
                unsafe {
                    setsockopt(
                        sock.as_raw_fd(),
                        level,
                        name,
                        (&bytes as *const i32).cast(),
                        size_of::<i32>() as u32,
                    );
                }
            }
        }
        let _ = (sock, bytes);
    }

    #[cfg(windows)]
    pub fn set_buffers(sock: &UdpSocket, bytes: i32) {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn setsockopt(s: usize, level: i32, name: i32, value: *const u8, len: i32) -> i32;
        }
        let (level, rcv, snd) = OPTS;
        for name in [rcv, snd] {
            // SAFETY: valid socket, pointer to a live i32 and its exact size
            unsafe {
                setsockopt(
                    sock.as_raw_socket() as usize,
                    level,
                    name,
                    (&bytes as *const i32).cast(),
                    size_of::<i32>() as i32,
                );
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    pub fn set_buffers(_sock: &UdpSocket, _bytes: i32) {}
}
