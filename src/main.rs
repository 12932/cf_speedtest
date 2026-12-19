use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

static CTRL_C_PRESSED: AtomicBool = AtomicBool::new(false);

static OUR_USER_AGENT: &str = concat!(
    "cf_speedtest (",
    env!("CARGO_PKG_VERSION"),
    ") https://github.com/12932/cf_speedtest"
);

static CONNECT_TIMEOUT_MILLIS: u64 = 9600;
static LATENCY_TEST_COUNT: u8 = 8;
static NEW_METAL_SLEEP_MILLIS: u64 = 250;
// Upper bound on total ramp-up time. We pick a per-thread stagger of
// TARGET_TOTAL_STAGGER_MS / threads, clamped to [MIN, NEW_METAL_SLEEP_MILLIS].
static TARGET_TOTAL_STAGGER_MS: u64 = 4000;
static MIN_STAGGER_MS: u64 = 20;
// Download read buffer. read() returns whatever has arrived, so a large buffer never
// delays counting; it lets a slow or busy CPU drain a backlog in one call.
const DOWNLOAD_READ_BUFFER: usize = 256 * 1024;
/// Socket read timeout during download and upload tests: how often a blocked thread wakes to
/// check the exit flag, so every thread stops within this long of the deadline
const TEST_POLL: Duration = Duration::from_millis(200);
/// A test connection that moves no data for this long is dropped and replaced
const STALL_TIMEOUT: Duration = Duration::from_secs(3);
/// Pause before replacing a test connection that failed
const RETRY_DELAY: Duration = Duration::from_millis(250);
/// How long to wait for test threads after the deadline. Reading threads stop within TEST_POLL;
/// one caught in a TCP connect or TLS handshake cannot be interrupted, so it is left to finish
/// on its own (it checks the exit flag as soon as it connects, then closes).
const JOIN_GRACE: Duration = Duration::from_millis(500);

mod args;
mod cipher_pick;
use args::{TlsCipher, UserArgs};

mod http;
mod tiny_tls;
mod tls;
use crate::http::HttpClient;

mod raw_socket;
mod signal;

mod localtime;
mod locations;
mod table;
#[cfg(test)]
mod tests;
mod udp;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Default)]
struct TestResults {
    down_measurements: Vec<usize>,
    up_measurements: Vec<usize>,
    download_completed: bool,
    upload_completed: bool,
}

struct PreambleData {
    timestamp: String,
    user_country_full: String,
    server_iata: String,
    server_city: String,
    server_country: String,
    latency: Duration,
    jitter: Duration,
    /// Set in UDP mode: latency and jitter above then come from these probes
    udp_ping: Option<udp::PingResult>,
}

struct SpeedtestResult {
    timestamp: String,
    server_iata: String,
    server_city: String,
    server_country: String,
    user_country: String,
    latency_ms: f64,
    jitter_ms: f64,
    download_median_bps: u64,
    download_avg_bps: u64,
    download_p90_bps: u64,
    upload_median_bps: u64,
    upload_avg_bps: u64,
    upload_p90_bps: u64,
    /// Set in UDP mode
    udp: Option<UdpExtras>,
    /// "tcp" or "udp"
    protocol: &'static str,
}

/// What a UDP run adds to structured output; a direction that didn't run is None
struct UdpExtras {
    packet_loss_pct: f64,
    packet_loss_up_pct: Option<f64>,
    packet_loss_down_pct: Option<f64>,
    download_loss_pct: Option<f64>,
    upload_loss_pct: Option<f64>,
}

impl UdpExtras {
    fn from(report: &udp::UdpReport) -> Self {
        let ping = &report.ping;
        UdpExtras {
            packet_loss_pct: ping.loss_pct(),
            packet_loss_up_pct: ping.up_loss_pct(),
            packet_loss_down_pct: ping.down_loss_pct(),
            download_loss_pct: report.download.as_ref().map(|t| t.loss_pct()),
            upload_loss_pct: report.upload.as_ref().map(|t| t.loss_pct()),
        }
    }
}

/// A JSON number, or null
fn json_num(v: Option<f64>) -> String {
    v.map_or("null".to_string(), |v| format!("{v:.2}"))
}

/// A CSV number, or an empty field
fn csv_num(v: Option<f64>) -> String {
    v.map_or(String::new(), |v| format!("{v:.2}"))
}

impl SpeedtestResult {
    fn bps_to_mbps(bps: u64) -> f64 {
        bps as f64 * 8.0 / 1_000_000.0
    }
}

struct UploadHelper {
    bytes_to_send: usize,
    byte_ctr: Arc<AtomicUsize>,
    total_uploaded_counter: Arc<AtomicUsize>,
    exit_signal: Arc<AtomicBool>,
}

impl std::io::Read for UploadHelper {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // upload is finished, or we are exiting
        if self.byte_ctr.load(Ordering::SeqCst) >= self.bytes_to_send
            || self.exit_signal.load(Ordering::SeqCst)
        {
            return Ok(0);
        }

        buf.fill(1);

        self.byte_ctr.fetch_add(buf.len(), Ordering::SeqCst);
        self.total_uploaded_counter
            .fetch_add(buf.len(), Ordering::SeqCst);
        Ok(buf.len())
    }
}

// Default test duration + a little bit more if we have extra threads
fn get_test_time(test_duration_seconds: u64, thread_count: u32) -> u64 {
    if thread_count > 4 {
        return test_duration_seconds + (thread_count as u64 - 4) / 4;
    }

    test_duration_seconds
}

/* Given n bytes, return
     a: unit of measurement in sensible form of bytes
     b: unit of measurement in sensible form of bits
 i.e 12939428 	-> (12.34 MB, 98.76 Mb)
     814811 	-> (795.8 KB, 6.36 Mb)
*/
fn get_appropriate_byte_unit(bytes: u64) -> (String, String) {
    const UNITS: [&str; 5] = [" ", "K", "M", "G", "T"];
    const KILOBYTE: f64 = 1024.0;

    let mut bytes = bytes as f64;
    let mut level = 0;

    while bytes >= KILOBYTE && level < UNITS.len() - 1 {
        bytes /= KILOBYTE;
        level += 1;
    }

    let byte_unit = UNITS[level];
    let mut bits = bytes * 8.0;
    let mut bit_unit = byte_unit.to_ascii_lowercase();

    if bits >= 1000.0 {
        bits /= 1000.0;
        bit_unit = match byte_unit {
            " " => "k",
            "K" => "m",
            "M" => "g",
            "G" => "t",
            "T" => "p",
            _ => "?",
        }
        .to_string();
    }

    (
        format!("{bytes:.2} {byte_unit}B"),
        format!("{bits:.2} {bit_unit}b"),
    )
}

fn get_appropriate_byte_unit_rate(bytes: u64) -> (String, String) {
    let (a, b) = get_appropriate_byte_unit(bytes);
    (format!("{a}/s"), format!("{b}it/s"))
}

/// Extract a JSON string value by key, e.g. extract_json_string(json, "country") for "country":"AU"
fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{}\":\"", key);
    let start = json.find(&pattern)? + pattern.len();
    let end = start + json[start..].find('"')?;
    Some(json[start..end].to_string())
}

/// Request path for `endpoint` on `server`, keeping any path prefix the server URL has
fn path_of(server: &str, endpoint: &str) -> String {
    let prefix = http::split_url(server)
        .map(|(_, _, p)| p.trim_end_matches('/'))
        .unwrap_or("");
    format!("{prefix}{endpoint}")
}

/// Returns (user_country, colo_iata) from the /meta endpoint
fn get_meta_info(server: &str, cipher: TlsCipher) -> Result<(String, String)> {
    get_meta_info_on(&mut HttpClient::new(server, cipher)?, server)
}

/// As get_meta_info, on an existing connection so later requests on it reach the same colo
fn get_meta_info_on(client: &mut HttpClient, server: &str) -> Result<(String, String)> {
    let referer = format!("{server}/");
    let body = client.get(&path_of(server, "/meta"), &[("Referer", &referer)])?;
    let body = String::from_utf8_lossy(&body);

    let country = extract_json_string(&body, "country");
    // colo is nested: "colo":{"iata":"PER",...}
    let colo_iata = body
        .find("\"colo\":{")
        .and_then(|pos| extract_json_string(&body[pos..], "iata"));

    match (country, colo_iata) {
        (Some(c), Some(i)) => Ok((c, i)),
        _ => Err("Could not parse /meta response. \
            Please update to the latest version and make a Github issue if the issue persists"
            .into()),
    }
}

// Compute jitter: mean absolute difference between consecutive latency samples
// Skips the first sample (TLS handshake warmup)
fn compute_jitter(latency_samples: &[Duration]) -> Duration {
    if latency_samples.len() <= 2 {
        return Duration::ZERO;
    }
    let samples = &latency_samples[1..];
    let diffs = samples.windows(2).map(|w| w[1].abs_diff(w[0]));
    let count = samples.len() - 1;
    let total: Duration = diffs.sum();
    total / count as u32
}

/// The `colo=` line of a /cdn-cgi/trace body: which colo answered the request
fn trace_colo(body: &[u8]) -> Option<String> {
    String::from_utf8_lossy(body)
        .lines()
        .find_map(|l| l.strip_prefix("colo="))
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
}

// Get http latency and jitter by requesting the cgi endpoint 8 times
// Latency = fastest sample, Jitter = mean absolute difference between consecutive samples (skipping first)
//
// Runs on the connection that fetched /meta: a TCP connection stays on one colo, while
// separate connections can be routed to different colos (issue #1). Also returns the colo
// the fastest sample's trace names, in case the connection was dropped and remade elsewhere.
fn get_latency_and_jitter(
    client: &mut HttpClient,
    server: &str,
) -> Result<(Duration, Duration, Option<String>)> {
    let start = Instant::now();

    let cgi_path = path_of(server, "/cdn-cgi/trace");
    let mut latency_vec = Vec::new();
    let mut best: Option<(Duration, Option<String>)> = None;

    for _ in 0..LATENCY_TEST_COUNT {
        // if vec length 2 or greater and we've spent a lot of time
        // 	calculating latency, exit early (we could be on satellite or sumthin)
        if latency_vec.len() >= 2 && start.elapsed() > Duration::from_secs(1) {
            break;
        }

        let now = Instant::now();

        let response = client.get(&cgi_path, &[])?;

        let total_time = now.elapsed();
        latency_vec.push(total_time);
        if best.as_ref().is_none_or(|(t, _)| total_time < *t) {
            best = Some((total_time, trace_colo(&response)));
        }
    }

    let (best_time, colo) = best.expect("at least one latency sample");
    let jitter = compute_jitter(&latency_vec);

    Ok((best_time, jitter, colo))
}

fn get_current_timestamp() -> String {
    localtime::now_string()
}

fn upload_test(
    server: &str,
    cipher: TlsCipher,
    bytes: usize,
    total_up_bytes_counter: &Arc<AtomicUsize>,
    exit_signal: &Arc<AtomicBool>,
) -> Result<()> {
    // A write or read blocked for STALL_TIMEOUT means the connection has stalled: give up
    // on it and reconnect. (Writes cannot use the short TEST_POLL timeout: a briefly full
    // send buffer is normal, and a timed-out send leaves the connection unusable.)
    let mut client = HttpClient::new(server, cipher)?.with_io_timeout(STALL_TIMEOUT);
    let upload_path = path_of(server, "/__up?measId=0");

    loop {
        let mut upload_helper = UploadHelper {
            bytes_to_send: bytes,
            byte_ctr: Arc::new(AtomicUsize::new(0)),
            total_uploaded_counter: total_up_bytes_counter.clone(),
            exit_signal: exit_signal.clone(),
        };

        // Streams the body chunked, then reads and discards the response. Once the test is
        // over the body ends early and the response is not waited for.
        if let Err(err) = client.post_chunked(
            &upload_path,
            &[("Content-Type", "text/plain;charset=UTF-8")],
            &mut upload_helper,
            Some(exit_signal),
        ) {
            // errors after the deadline are just connections being dropped
            if exit_signal.load(Ordering::Relaxed) || CTRL_C_PRESSED.load(Ordering::Relaxed) {
                return Ok(());
            }
            eprintln!("Error in upload thread: {err}");
            // the client reconnects on the next request; keep this thread in the test
            std::thread::sleep(RETRY_DELAY);
            continue;
        }

        if exit_signal.load(Ordering::Relaxed) {
            return Ok(());
        }
    }
}

// download some bytes from the speedtest server using raw encrypted byte reading
fn download_test(
    server: &str,
    cipher: TlsCipher,
    bytes_to_request: usize,
    total_bytes_counter: &Arc<AtomicUsize>,
    exit_signal: &Arc<AtomicBool>,
) -> Result<()> {
    let download_url = format!("{server}/__down?measId=0");
    let mut buf = vec![0u8; DOWNLOAD_READ_BUFFER];
    // Keep making new requests until exit_signal is set
    loop {
        // exit if we have passed deadline
        if exit_signal.load(Ordering::Relaxed) {
            return Ok(());
        }

        // Establish connection, perform TLS handshake, send HTTP request
        let mut conn = match raw_socket::RawDownloadConnection::connect(
            &download_url,
            bytes_to_request,
            cipher,
        ) {
            Ok(conn) => conn,
            Err(err) => {
                if exit_signal.load(Ordering::Relaxed) || CTRL_C_PRESSED.load(Ordering::Relaxed) {
                    return Ok(());
                }
                eprintln!("Error in download thread: {err}");
                // try again shortly rather than losing this thread for the rest of the test
                std::thread::sleep(RETRY_DELAY);
                continue;
            }
        };

        // Short read timeouts: a blocked read wakes every TEST_POLL to check the exit flag
        // and the stall clock, instead of sitting out the full connect timeout
        if let Err(err) = conn.set_read_timeout(TEST_POLL) {
            if !exit_signal.load(Ordering::Relaxed) && !CTRL_C_PRESSED.load(Ordering::Relaxed) {
                eprintln!("Error in download thread: {err}");
            }
            continue;
        }

        let mut total_bytes_sank: usize = 0;
        let mut last_data = Instant::now();

        // Read from this connection until it's exhausted
        loop {
            // exit if we have passed deadline
            if exit_signal.load(Ordering::Relaxed) {
                return Ok(());
            }

            // Read raw encrypted bytes directly from socket (no TLS decryption!)
            let bytes_read = match conn.read_encrypted_bytes(&mut buf) {
                Ok(n) => n,
                // the read timed out: Windows says TimedOut, Unix WouldBlock
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if last_data.elapsed() >= STALL_TIMEOUT {
                        // gone silent without closing: replace it
                        break;
                    }
                    continue;
                }
                Err(err) => {
                    // errors after the deadline are just connections being dropped
                    if !exit_signal.load(Ordering::Relaxed)
                        && !CTRL_C_PRESSED.load(Ordering::Relaxed)
                    {
                        eprintln!("Error reading from socket: {err}");
                    }
                    // Connection error, break to create a new connection
                    break;
                }
            };
            last_data = Instant::now();

            if bytes_read == 0 {
                if total_bytes_sank == 0 {
                    eprintln!("Cloudflare sent an empty response?");
                }
                // Connection exhausted, break inner loop to make a new request
                break;
            }

            // Count the encrypted bytes we received (wire bytes including TLS overhead)
            total_bytes_sank += bytes_read;
            total_bytes_counter.fetch_add(bytes_read, Ordering::SeqCst);
        }
    }
}

fn collect_preamble_data(server: &str, cipher: TlsCipher) -> PreambleData {
    // One connection for /meta and the latency samples, so both describe the same colo
    let mut client = HttpClient::new(server, cipher).expect("Couldn't connect to the server");
    let timestamp = get_current_timestamp();
    let (user_country, meta_iata) =
        get_meta_info_on(&mut client, server).expect("Couldn't get meta info");
    let (latency, jitter, trace_iata) =
        get_latency_and_jitter(&mut client, server).expect("Couldn't get server latency");
    // The trace response names the colo the latency was measured to
    let server_iata = trace_iata.unwrap_or(meta_iata);
    let mut preamble = build_preamble(timestamp, &user_country, server_iata);
    preamble.latency = latency;
    preamble.jitter = jitter;
    preamble
}

/// Timestamp and locations from /meta, without measuring latency
fn collect_location(server: &str, cipher: TlsCipher) -> PreambleData {
    let timestamp = get_current_timestamp();
    let (user_country, server_iata) =
        get_meta_info(server, cipher).expect("Couldn't get meta info");
    build_preamble(timestamp, &user_country, server_iata)
}

fn build_preamble(timestamp: String, user_country: &str, server_iata: String) -> PreambleData {
    let user_country_full = locations::lookup_country(user_country)
        .unwrap_or("UNKNOWN")
        .to_string();

    let colo_info = locations::lookup_iata(&server_iata).unwrap_or(("UNKNOWN", "UNKNOWN"));

    let server_city = colo_info.0.to_string();
    let server_country = locations::lookup_country(colo_info.1)
        .unwrap_or("UNKNOWN")
        .to_string();

    PreambleData {
        timestamp,
        user_country_full,
        server_iata,
        server_city,
        server_country,
        latency: Duration::ZERO,
        jitter: Duration::ZERO,
        udp_ping: None,
    }
}

/// Fill latency and jitter from UDP probes, for UDP mode
fn apply_udp_ping(preamble: &mut PreambleData, ping: udp::PingResult) {
    preamble.latency = ping.min_rtt().unwrap_or(Duration::ZERO);
    preamble.jitter = compute_jitter(&ping.rtts);
    preamble.udp_ping = Some(ping);
}

fn print_preamble(data: &PreambleData) {
    println!(
        "{:<32} cf_speedtest v{}",
        "Version:",
        env!("CARGO_PKG_VERSION")
    );
    println!("{:<32} {}", "Start:", data.timestamp);
    println!("{:<32} {}", "Your Location:", data.user_country_full);
    println!(
        "{:<32} {} - {}, {}",
        "Server Location:", data.server_iata, data.server_city, data.server_country
    );
    match &data.udp_ping {
        None => {
            println!("{:<32} {}ms", "Latency (HTTP):", data.latency.as_millis());
            println!("{:<32} {}ms\n", "Jitter (HTTP):", data.jitter.as_millis());
        }
        Some(ping) => {
            if ping.received == 0 {
                println!("{:<32} no replies", "Latency (UDP):");
            } else {
                println!(
                    "{:<32} {:.1}ms",
                    "Latency (UDP):",
                    data.latency.as_secs_f64() * 1000.0
                );
            }
            println!(
                "{:<32} {:.1}ms",
                "Jitter (UDP):",
                data.jitter.as_secs_f64() * 1000.0
            );
            let split = match (ping.up_loss_pct(), ping.down_loss_pct()) {
                (Some(up), Some(down)) => format!(" (up {up:.1}%, down {down:.1}%)"),
                _ => String::new(),
            };
            println!(
                "{:<32} {:.1}% of {} probes{split}\n",
                "Packet Loss (UDP):",
                ping.loss_pct(),
                ping.sent
            );
        }
    }
}

// Spawn a given amount of threads to run a specific test
fn spawn_test_threads<F>(
    threads_to_spawn: u32,
    target_test: Arc<F>,
    bytes_to_request: usize,
    total_bytes_counter: &Arc<AtomicUsize>,
    exit_signal: &Arc<AtomicBool>,
) -> Vec<JoinHandle<()>>
where
    F: Fn(
            usize,
            &Arc<AtomicUsize>,
            &Arc<AtomicBool>,
        ) -> std::result::Result<(), Box<dyn std::error::Error>>
        + Send
        + Sync
        + 'static,
{
    let mut thread_handles = vec![];

    let per_thread_stagger_ms = (TARGET_TOTAL_STAGGER_MS / threads_to_spawn.max(1) as u64)
        .clamp(MIN_STAGGER_MS, NEW_METAL_SLEEP_MILLIS);

    for i in 0..threads_to_spawn {
        let target_test_clone = Arc::clone(&target_test);
        let total_downloaded_bytes_counter = Arc::clone(total_bytes_counter);
        let exit_signal_clone = Arc::clone(exit_signal);
        let handle = std::thread::spawn(move || {
            if i > 0 {
                // sleep a little so each connection lands on a new cloudflare metal
                // (each metal throttles to ~1 gigabit per flow)
                std::thread::sleep(std::time::Duration::from_millis(
                    i as u64 * per_thread_stagger_ms,
                ));
            }

            match target_test_clone(
                bytes_to_request,
                &total_downloaded_bytes_counter,
                &exit_signal_clone,
            ) {
                Ok(_) => {}
                Err(e) => {
                    if !CTRL_C_PRESSED.load(Ordering::Relaxed) {
                        eprintln!("Error in test thread {i}: {e:?}");
                    }
                }
            }
        });
        thread_handles.push(handle);
    }

    thread_handles
}

fn run_download_test(
    config: &UserArgs,
    cipher: TlsCipher,
    results: Arc<Mutex<TestResults>>,
    quiet: bool,
) {
    let total_downloaded_bytes_counter = Arc::new(AtomicUsize::new(0));
    let exit_signal = Arc::new(AtomicBool::new(false));
    let down_deadline = Instant::now()
        + Duration::from_secs(get_test_time(
            config.test_duration_seconds,
            config.download_threads,
        ));

    let server = config.server.clone();
    let target_test = Arc::new(
        move |bytes: usize, total: &Arc<AtomicUsize>, exit: &Arc<AtomicBool>| -> Result<()> {
            download_test(&server, cipher, bytes, total, exit)
        },
    );
    let down_handles = spawn_test_threads(
        config.download_threads,
        target_test,
        config.bytes_to_download,
        &total_downloaded_bytes_counter,
        &exit_signal,
    );

    let mut last_bytes_down = 0;
    total_downloaded_bytes_counter.store(0, Ordering::SeqCst);
    let mut down_measurements = vec![];

    // Calculate and print download speed
    loop {
        std::thread::sleep(std::time::Duration::from_millis(1000));

        // exit if we have passed the deadline
        if Instant::now() > down_deadline {
            exit_signal.store(true, Ordering::SeqCst);
            break;
        }

        let bytes_down = total_downloaded_bytes_counter.load(Ordering::Relaxed);
        let bytes_down_diff = bytes_down.saturating_sub(last_bytes_down);

        down_measurements.push(bytes_down_diff);

        // Update shared results
        results
            .lock()
            .expect("Results lock poisoned, please try re-running")
            .down_measurements = down_measurements.clone();

        if !quiet {
            let speed_values = get_appropriate_byte_unit(bytes_down_diff as u64);
            println!(
                "Download: {bit_speed:>12.*}it/s       ({byte_speed:>10.*}/s)",
                16,
                16,
                byte_speed = speed_values.0,
                bit_speed = speed_values.1
            );
            io::stdout().flush().unwrap();
        }
        last_bytes_down = bytes_down;
    }

    if !quiet {
        println!("Waiting for download threads to finish...");
    }
    join_with_grace(down_handles);

    // Mark download as completed
    if let Ok(mut shared_results) = results.lock() {
        shared_results.down_measurements = down_measurements;
        shared_results.download_completed = true;
    }
}

fn run_upload_test(
    config: &UserArgs,
    cipher: TlsCipher,
    results: Arc<Mutex<TestResults>>,
    quiet: bool,
) {
    let exit_signal = Arc::new(AtomicBool::new(false));
    let total_uploaded_bytes_counter = Arc::new(AtomicUsize::new(0));

    let up_deadline = Instant::now()
        + Duration::from_secs(get_test_time(
            config.test_duration_seconds,
            config.upload_threads,
        ));

    let server = config.server.clone();
    let target_test = Arc::new(
        move |bytes: usize, total: &Arc<AtomicUsize>, exit: &Arc<AtomicBool>| -> Result<()> {
            upload_test(&server, cipher, bytes, total, exit)
        },
    );
    let up_handles = spawn_test_threads(
        config.upload_threads,
        target_test,
        config.bytes_to_upload,
        &total_uploaded_bytes_counter,
        &exit_signal,
    );

    let mut last_bytes_up = 0;
    let mut up_measurements = vec![];
    total_uploaded_bytes_counter.store(0, Ordering::SeqCst);

    // Calculate and print upload speed
    loop {
        std::thread::sleep(std::time::Duration::from_millis(1000));

        // exit if we have passed the deadline
        if Instant::now() > up_deadline {
            exit_signal.store(true, Ordering::SeqCst);
            break;
        }

        let bytes_up = total_uploaded_bytes_counter.load(Ordering::Relaxed);

        let bytes_up_diff = bytes_up.saturating_sub(last_bytes_up);
        up_measurements.push(bytes_up_diff);

        // Update shared results
        results
            .lock()
            .expect("Results lock poisoned, please try re-running")
            .up_measurements = up_measurements.clone();

        if !quiet {
            let speed_values = get_appropriate_byte_unit(bytes_up_diff as u64);

            println!(
                "Upload:   {bit_speed:>12.*}it/s       ({byte_speed:>10.*}/s)",
                16,
                16,
                byte_speed = speed_values.0,
                bit_speed = speed_values.1
            );

            io::stdout().flush().unwrap();
        }
        last_bytes_up = bytes_up;
    }

    // wait for upload threads to finish
    if !quiet {
        println!("Waiting for upload threads to finish...");
    }
    join_with_grace(up_handles);

    // Mark upload as completed
    if let Ok(mut shared_results) = results.lock() {
        shared_results.up_measurements = up_measurements;
        shared_results.upload_completed = true;
    }
}

fn compute_statistics(data: &mut [usize]) -> (f64, f64, usize, usize, usize, usize) {
    if data.is_empty() {
        return (0f64, 0f64, 0, 0, 0, 0);
    }

    data.sort();

    let len = data.len();
    let sum: usize = data.iter().sum();
    let average = sum as f64 / len as f64;

    let median = if len.is_multiple_of(2) {
        (data[len / 2 - 1] + data[len / 2]) as f64 / 2.0
    } else {
        data[len / 2] as f64
    };

    let p90_index = (0.90 * len as f64).ceil() as usize - 1;
    let p99_index = (0.99 * len as f64).ceil() as usize - 1;

    let min = data[0];
    let max = *data.last().unwrap();

    (median, average, data[p90_index], data[p99_index], min, max)
}

fn print_results_table(results: &TestResults) {
    print_results_table_for(results, "TCP");
}

fn print_results_table_for(results: &TestResults, protocol: &str) {
    let mut down_measurements = results.down_measurements.clone();
    let mut up_measurements = results.up_measurements.clone();

    let (download_median, download_avg, download_p90, _, _, _) =
        compute_statistics(&mut down_measurements);
    let (upload_median, upload_avg, upload_p90, _, _, _) = compute_statistics(&mut up_measurements);

    let mut rows = vec![vec![
        protocol.to_string(),
        "Median".to_string(),
        "Average".to_string(),
        "90th pctile".to_string(),
    ]];

    // Populate rows based on computed statistics
    if results.download_completed || !results.down_measurements.is_empty() {
        rows.push(vec![
            "DOWN".to_string(),
            get_appropriate_byte_unit_rate(download_median as u64).1,
            get_appropriate_byte_unit_rate(download_avg as u64).1,
            get_appropriate_byte_unit_rate(download_p90 as u64).1,
        ]);
    }

    if results.upload_completed || !results.up_measurements.is_empty() {
        rows.push(vec![
            "UP".to_string(),
            get_appropriate_byte_unit_rate(upload_median as u64).1,
            get_appropriate_byte_unit_rate(upload_avg as u64).1,
            get_appropriate_byte_unit_rate(upload_p90 as u64).1,
        ]);
    }

    let table = table::format_ascii_table(rows);
    print!("\n{}\n{}\n", get_current_timestamp(), table);
}

fn build_speedtest_result(
    preamble: &PreambleData,
    results: &TestResults,
    udp_report: Option<&udp::UdpReport>,
) -> SpeedtestResult {
    let mut down = results.down_measurements.clone();
    let mut up = results.up_measurements.clone();

    let (down_median, down_avg, down_p90, _, _, _) = compute_statistics(&mut down);
    let (up_median, up_avg, up_p90, _, _, _) = compute_statistics(&mut up);

    SpeedtestResult {
        timestamp: preamble.timestamp.clone(),
        server_iata: preamble.server_iata.clone(),
        server_city: preamble.server_city.clone(),
        server_country: preamble.server_country.clone(),
        user_country: preamble.user_country_full.clone(),
        latency_ms: preamble.latency.as_secs_f64() * 1000.0,
        jitter_ms: preamble.jitter.as_secs_f64() * 1000.0,
        download_median_bps: down_median as u64,
        download_avg_bps: down_avg as u64,
        download_p90_bps: down_p90 as u64,
        upload_median_bps: up_median as u64,
        upload_avg_bps: up_avg as u64,
        upload_p90_bps: up_p90 as u64,
        udp: udp_report.map(UdpExtras::from),
        protocol: if udp_report.is_some() { "udp" } else { "tcp" },
    }
}

fn print_json_results(r: &SpeedtestResult) {
    println!(
        r#"{{
  "version": "cf_speedtest {}",
  "protocol": "{}",
  "timestamp": "{}",
  "server_iata": "{}",
  "server_city": "{}",
  "server_country": "{}",
  "user_country": "{}",
  "latency_ms": {:.2},
  "jitter_ms": {:.2},
  "download_median_bps": {},
  "download_avg_bps": {},
  "download_p90_bps": {},
  "download_median_mbps": {:.2},
  "download_avg_mbps": {:.2},
  "download_p90_mbps": {:.2},
  "upload_median_bps": {},
  "upload_avg_bps": {},
  "upload_p90_bps": {},
  "upload_median_mbps": {:.2},
  "upload_avg_mbps": {:.2},
  "upload_p90_mbps": {:.2}{}
}}"#,
        env!("CARGO_PKG_VERSION"),
        r.protocol,
        r.timestamp,
        r.server_iata,
        r.server_city,
        r.server_country,
        r.user_country,
        r.latency_ms,
        r.jitter_ms,
        r.download_median_bps,
        r.download_avg_bps,
        r.download_p90_bps,
        SpeedtestResult::bps_to_mbps(r.download_median_bps),
        SpeedtestResult::bps_to_mbps(r.download_avg_bps),
        SpeedtestResult::bps_to_mbps(r.download_p90_bps),
        r.upload_median_bps,
        r.upload_avg_bps,
        r.upload_p90_bps,
        SpeedtestResult::bps_to_mbps(r.upload_median_bps),
        SpeedtestResult::bps_to_mbps(r.upload_avg_bps),
        SpeedtestResult::bps_to_mbps(r.upload_p90_bps),
        r.udp.as_ref().map(udp_json).unwrap_or_default(),
    );
}

/// The fields a UDP run adds to the JSON output, each with its leading comma
fn udp_json(u: &UdpExtras) -> String {
    format!(
        ",\n  \"packet_loss_pct\": {:.2},\n  \
         \"packet_loss_up_pct\": {},\n  \"packet_loss_down_pct\": {},\n  \
         \"download_loss_pct\": {},\n  \"upload_loss_pct\": {}",
        u.packet_loss_pct,
        json_num(u.packet_loss_up_pct),
        json_num(u.packet_loss_down_pct),
        json_num(u.download_loss_pct),
        json_num(u.upload_loss_pct),
    )
}

/// Extra CSV columns in UDP mode
const UDP_CSV_HEADER: &str = ",packet_loss_pct,packet_loss_up_pct,packet_loss_down_pct,\
download_loss_pct,upload_loss_pct";

/// The UDP columns of a CSV row, with their leading comma
fn udp_csv(u: &UdpExtras) -> String {
    format!(
        ",{:.2},{},{},{},{}",
        u.packet_loss_pct,
        csv_num(u.packet_loss_up_pct),
        csv_num(u.packet_loss_down_pct),
        csv_num(u.download_loss_pct),
        csv_num(u.upload_loss_pct),
    )
}

fn print_csv_results(r: &SpeedtestResult, no_header: bool) {
    if !no_header {
        println!(
            "version,protocol,timestamp,server_iata,server_city,server_country,user_country,latency_ms,jitter_ms,download_median_bps,download_avg_bps,download_p90_bps,download_median_mbps,download_avg_mbps,download_p90_mbps,upload_median_bps,upload_avg_bps,upload_p90_bps,upload_median_mbps,upload_avg_mbps,upload_p90_mbps{}",
            if r.udp.is_some() { UDP_CSV_HEADER } else { "" }
        );
    }
    println!(
        "\"cf_speedtest {}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",{:.2},{:.2},{},{},{},{:.2},{:.2},{:.2},{},{},{},{:.2},{:.2},{:.2}{}",
        env!("CARGO_PKG_VERSION"),
        r.protocol,
        r.timestamp,
        r.server_iata,
        r.server_city,
        r.server_country,
        r.user_country,
        r.latency_ms,
        r.jitter_ms,
        r.download_median_bps,
        r.download_avg_bps,
        r.download_p90_bps,
        SpeedtestResult::bps_to_mbps(r.download_median_bps),
        SpeedtestResult::bps_to_mbps(r.download_avg_bps),
        SpeedtestResult::bps_to_mbps(r.download_p90_bps),
        r.upload_median_bps,
        r.upload_avg_bps,
        r.upload_p90_bps,
        SpeedtestResult::bps_to_mbps(r.upload_median_bps),
        SpeedtestResult::bps_to_mbps(r.upload_avg_bps),
        SpeedtestResult::bps_to_mbps(r.upload_p90_bps),
        r.udp.as_ref().map(udp_csv).unwrap_or_default(),
    );
}

/// --udp-rate in bits per second; None means find the rate automatically
fn udp_rate_bps(explicit_mbps: Option<f64>) -> Option<u64> {
    explicit_mbps.map(|mbps| (mbps * 1_000_000.0) as u64)
}

/// The rate for one direction: --udp-rate if given, otherwise search for it
fn udp_target_rate(
    test: &mut udp::UdpTest,
    dir: udp::Direction,
    config: &UserArgs,
    quiet: bool,
) -> udp::Result<(u64, Option<u64>)> {
    if let Some(rate) = udp_rate_bps(config.udp_rate_mbps) {
        return Ok((rate, None));
    }
    if !quiet {
        let what = match dir {
            udp::Direction::Download => "download",
            udp::Direction::Upload => "upload",
        };
        println!("Finding the UDP {what} rate...");
    }
    test.find_rate(dir, config.udp_streams, |step| {
        if !quiet {
            let mbit = |bps: u64| bps as f64 / 1_000_000.0;
            println!(
                "  {:>8.1} Mbit/s target: {:>8.1} Mbit/s arrived, {:>5.1}% loss, {:>2} flows{}",
                mbit(step.target_bps),
                mbit(step.delivered_bps),
                step.loss_pct,
                step.flows,
                if step.clean() {
                    ""
                } else if step.retry == udp::Retry::MoreFlows {
                    "  <- retrying with more flows"
                } else if step.retry == udp::Retry::SameFlows {
                    "  <- checking again"
                } else {
                    "  <- limit"
                }
            );
        }
    })
    .map(|found| (found.rate_bps, Some(found.per_flow_bps)))
}

/// UDP mode: latency, jitter and loss from UDP probes, then UDP download and upload
fn run_udp_mode(
    config: &UserArgs,
    quiet: bool,
    shared: &Arc<Mutex<TestResults>>,
) -> (PreambleData, TestResults, udp::UdpReport) {
    let mut preamble = collect_location(
        &config.server,
        config.cipher().unwrap_or(TlsCipher::Chacha20Poly1305),
    );
    let fail = |e: Box<dyn std::error::Error + Send + Sync>| -> ! {
        eprintln!("UDP test failed: {e}");
        std::process::exit(1);
    };

    let mut test = udp::UdpTest::connect(
        &config.udp_server,
        Duration::from_secs(config.test_duration_seconds),
    )
    .unwrap_or_else(|e| fail(e));
    let ping = test.ping().unwrap_or_else(|e| fail(e));
    apply_udp_ping(&mut preamble, ping.clone());
    if !quiet {
        print_preamble(&preamble);
    }

    let mut results = TestResults::default();
    let mut report = udp::UdpReport {
        ping,
        ..Default::default()
    };

    if !config.upload_only {
        let dir = udp::Direction::Download;
        let (rate, per_flow) =
            udp_target_rate(&mut test, dir, config, quiet).unwrap_or_else(|e| fail(e));
        // each printed second also goes to the shared results, for a Ctrl-C
        let live = Arc::clone(shared);
        test.on_sample = Some(Arc::new(move |s| {
            publish(&live, |r| r.down_measurements.push(s));
        }));
        let down = test
            .measure(dir, rate, per_flow, config.udp_streams, quiet)
            .unwrap_or_else(|e| fail(e));
        results.down_measurements = down.samples.clone();
        results.download_completed = true;
        publish(shared, |r| {
            r.down_measurements = down.samples.clone();
            r.download_completed = true;
        });
        report.download = Some(down);
    }
    if !config.download_only {
        if !quiet {
            println!("Starting upload tests...");
        }
        let dir = udp::Direction::Upload;
        let (rate, per_flow) =
            udp_target_rate(&mut test, dir, config, quiet).unwrap_or_else(|e| fail(e));
        let live = Arc::clone(shared);
        test.on_sample = Some(Arc::new(move |s| {
            publish(&live, |r| r.up_measurements.push(s));
        }));
        let up = test
            .measure(dir, rate, per_flow, config.udp_streams, quiet)
            .unwrap_or_else(|e| fail(e));
        results.up_measurements = up.samples.clone();
        results.upload_completed = true;
        // the server's count of what arrived replaces the live send-side samples
        publish(shared, |r| {
            r.up_measurements = up.samples.clone();
            r.upload_completed = true;
        });
        report.upload = Some(up);
    }

    (preamble, results, report)
}

fn main() {
    let mut config = UserArgs::from_env();
    config.validate().expect("Invalid arguments");

    let quiet = config.format.is_some();

    let results = Arc::new(Mutex::new(TestResults::default()));
    let results_clone = Arc::clone(&results);
    let protocol = if config.udp { "UDP" } else { "TCP" };

    // Set up CTRL-C handler
    signal::install(move || {
        if !quiet {
            println!("\n\nReceived CTRL-C, printing current results...");
            if let Ok(current_results) = results_clone.lock() {
                print_results_table_for(&current_results, protocol);
            }
        }
        std::process::exit(0);
    })
    .expect("Error setting CTRL-C handler");

    if config.udp {
        let (preamble, udp_results, report) = run_udp_mode(&config, quiet, &results);
        match config.format.as_deref() {
            Some("json") => print_json_results(&build_speedtest_result(
                &preamble,
                &udp_results,
                Some(&report),
            )),
            Some("csv") => print_csv_results(
                &build_speedtest_result(&preamble, &udp_results, Some(&report)),
                config.no_header,
            ),
            _ => print_results_table_for(&udp_results, "UDP"),
        }
        return;
    }

    // Time the ciphers on a background thread while the probes wait on the network
    let pick = cipher_pick::start(config.cipher(), config.download_only);

    // Collect preamble data (meta info, latency, jitter). The probes are a few small
    // requests, so their cipher does not matter: use the fixed one, else ChaCha20.
    let probe_cipher = config.cipher().unwrap_or(TlsCipher::Chacha20Poly1305);
    let preamble = collect_preamble_data(&config.server, probe_cipher);
    let pick = pick.join().expect("cipher benchmark thread panicked");
    let cipher = pick.cipher;
    if !quiet {
        print_preamble(&preamble);
    }

    if !config.upload_only {
        run_download_test(&config, cipher, Arc::clone(&results), quiet);
    }

    if !config.download_only {
        if !quiet {
            println!("Starting upload tests...");
        }
        run_upload_test(&config, cipher, Arc::clone(&results), quiet);
    }

    // Output final results
    let final_results = results
        .lock()
        .expect("Results lock poisoned, please try re-running");

    match config.format.as_deref() {
        Some("json") => {
            let result = build_speedtest_result(&preamble, &final_results, None);
            print_json_results(&result);
        }
        Some("csv") => {
            let result = build_speedtest_result(&preamble, &final_results, None);
            print_csv_results(&result, config.no_header);
        }
        _ => {
            print_results_table(&final_results);
        }
    }
}

/// Wait up to JOIN_GRACE for test threads to finish. Any still running are detached: they
/// exit on their own once their connect or handshake returns.
fn join_with_grace<T>(handles: Vec<std::thread::JoinHandle<T>>) {
    let deadline = Instant::now() + JOIN_GRACE;
    while Instant::now() < deadline && !handles.iter().all(|h| h.is_finished()) {
        std::thread::sleep(Duration::from_millis(5));
    }
    for handle in handles {
        if handle.is_finished() {
            // a panicked test thread has already printed its message
            let _ = handle.join();
        }
    }
}

/// Update the shared results that a Ctrl-C prints
fn publish(shared: &Mutex<TestResults>, update: impl FnOnce(&mut TestResults)) {
    if let Ok(mut r) = shared.lock() {
        update(&mut r);
    }
}
