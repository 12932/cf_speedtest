use super::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsCipher {
    Chacha20Poly1305,
    Aes128Gcm,
}

impl std::str::FromStr for TlsCipher {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "chacha20" | "chacha20poly1305" => Ok(TlsCipher::Chacha20Poly1305),
            "aes128" | "aes128gcm" => Ok(TlsCipher::Aes128Gcm),
            other => Err(format!(
                "unknown cipher '{other}' (valid: auto, chacha20, aes128)"
            )),
        }
    }
}

/// A speedtest CLI written in Rust
#[derive(Clone, Debug, PartialEq)]
pub struct UserArgs {
    /// how many download threads to use (default 8)
    pub download_threads: u32,
    /// how many upload threads to use (default 8)
    pub upload_threads: u32,
    /// when set, only run the download test
    pub download_only: bool,
    /// when set, only run the upload test
    pub upload_only: bool,
    /// the amount of bytes to download in a single request (default 100MB)
    pub bytes_to_download: usize,
    /// the amount of bytes to upload in a single request (default 50MB)
    pub bytes_to_upload: usize,
    /// how many seconds to run each upload/download test for (default 12)
    pub test_duration_seconds: u64,
    /// output format: json or csv (default: human-readable)
    pub format: Option<String>,
    /// when set, omit the header row from CSV output
    pub no_header: bool,
    /// base URL of the speedtest server
    pub server: String,
    /// TLS cipher: auto, chacha20 or aes128
    pub cipher: String,
    /// when set, run the speed test over UDP instead of TCP
    pub udp: bool,
    /// host:port of the UDP test server
    pub udp_server: String,
    /// how many UDP flows to use (default: more as the rate rises)
    pub udp_streams: Option<u32>,
    /// UDP target rate in Mbit/s for both directions (default: found automatically)
    pub udp_rate_mbps: Option<f64>,
}

impl Default for UserArgs {
    fn default() -> Self {
        UserArgs {
            download_threads: 8,
            upload_threads: 8,
            download_only: false,
            upload_only: false,
            bytes_to_download: 100 * 1024 * 1024,
            bytes_to_upload: 50 * 1024 * 1024,
            test_duration_seconds: 12,
            format: None,
            no_header: false,
            server: String::from("https://speedtest.obscenegaming.net"),
            cipher: String::from("auto"),
            udp: false,
            udp_server: String::from("speedtest-udp.obscenegaming.net:443"),
            udp_streams: None,
            udp_rate_mbps: None,
        }
    }
}

/// Result of parsing the command line
#[derive(Debug, PartialEq)]
pub enum ParsedArgs {
    Run(UserArgs),
    Help,
}

const HELP_OPTIONS: &str = "\
A speedtest CLI written in Rust

Options:
  --download-threads
                    how many download threads to use (default 8)
  --upload-threads  how many upload threads to use (default 8)
  -d, --download-only
                    when set, only run the download test
  -u, --upload-only when set, only run the upload test
  --bytes-to-download
                    the amount of bytes to download in a single request (default
                    100MB)
  --bytes-to-upload the amount of bytes to upload in a single request (default
                    50MB)
  --test-duration-seconds
                    how many seconds to run each upload/download test for
                    (default 12)
  --format          output format: json or csv (default: human-readable)
  --no-header       when set, omit the header row from CSV output
  --server          base URL of the speedtest server (default
                    https://speedtest.obscenegaming.net)
  --cipher          TLS cipher: auto (default: times both on this CPU at
                    startup and uses the faster), chacha20 or aes128
  --udp             run the speed test over UDP instead of TCP: latency,
                    jitter, packet loss, download and upload (beta)
  --udp-server      host:port of the UDP test server (default
                    speedtest-udp.obscenegaming.net:443)
  --udp-streams     how many UDP flows to use (default: more as the rate rises)
  --udp-rate        UDP target rate in Mbit/s for both directions (default:
                    found automatically)
  --help, help      display usage information
";

pub fn help_text(program: &str) -> String {
    format!(
        "Usage: {program} [--download-threads <download-threads>] [--upload-threads <upload-threads>] \
         [-d] [-u] [--bytes-to-download <bytes-to-download>] [--bytes-to-upload <bytes-to-upload>] \
         [--test-duration-seconds <test-duration-seconds>] [--format <format>] [--no-header] \
         [--server <server>] [--cipher <cipher>] [--udp] \
         [--udp-server <udp-server>] [--udp-streams <udp-streams>] [--udp-rate <udp-rate>]\
         \n\n{HELP_OPTIONS}"
    )
}

fn parse_num<T: std::str::FromStr>(name: &str, value: &str) -> std::result::Result<T, String>
where
    T::Err: std::fmt::Display,
{
    value
        .parse()
        .map_err(|e| format!("Error parsing option '{name}' with value '{value}': {e}"))
}

impl UserArgs {
    /// Parse command-line arguments (without the program name).
    /// Accepts `--flag value` and `--flag=value`. Errors use argh's wording.
    pub fn parse<I, S>(args: I) -> std::result::Result<ParsedArgs, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut out = UserArgs::default();
        let mut it = args.into_iter().map(Into::into);

        while let Some(arg) = it.next() {
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
                _ => (arg.clone(), None),
            };

            // switches take no value
            let switch = match name.as_str() {
                "--help" | "-h" | "help" => return Ok(ParsedArgs::Help),
                "-d" | "--download-only" => Some(&mut out.download_only),
                "-u" | "--upload-only" => Some(&mut out.upload_only),
                "--no-header" => Some(&mut out.no_header),
                "--udp" => Some(&mut out.udp),
                _ => None,
            };
            if let Some(flag) = switch {
                if inline.is_some() {
                    return Err(format!("Unrecognized argument: {arg}"));
                }
                *flag = true;
                continue;
            }

            let known = matches!(
                name.as_str(),
                "--download-threads"
                    | "--upload-threads"
                    | "--bytes-to-download"
                    | "--bytes-to-upload"
                    | "--test-duration-seconds"
                    | "--format"
                    | "--server"
                    | "--cipher"
                    | "--udp-server"
                    | "--udp-streams"
                    | "--udp-rate"
            );
            if !known {
                return Err(format!("Unrecognized argument: {arg}"));
            }

            let value = match inline.or_else(|| it.next()) {
                Some(v) => v,
                None => return Err(format!("No value provided for option '{name}'.")),
            };

            match name.as_str() {
                "--download-threads" => out.download_threads = parse_num(&name, &value)?,
                "--upload-threads" => out.upload_threads = parse_num(&name, &value)?,
                "--bytes-to-download" => out.bytes_to_download = parse_num(&name, &value)?,
                "--bytes-to-upload" => out.bytes_to_upload = parse_num(&name, &value)?,
                "--test-duration-seconds" => out.test_duration_seconds = parse_num(&name, &value)?,
                "--format" => out.format = Some(value),
                "--server" => out.server = value,
                "--cipher" => out.cipher = value,
                "--udp-server" => out.udp_server = value,
                "--udp-streams" => out.udp_streams = Some(parse_num(&name, &value)?),
                "--udp-rate" => out.udp_rate_mbps = Some(parse_num(&name, &value)?),
                _ => unreachable!("checked above"),
            }
        }

        Ok(ParsedArgs::Run(out))
    }

    /// Parse `std::env::args()`, printing help or an error and exiting where needed
    pub fn from_env() -> UserArgs {
        let mut argv = std::env::args();
        let program = argv
            .next()
            .as_deref()
            .and_then(|p| {
                std::path::Path::new(p)
                    .file_name()?
                    .to_str()
                    .map(String::from)
            })
            .unwrap_or_else(|| String::from("cf_speedtest"));

        match UserArgs::parse(argv) {
            Ok(ParsedArgs::Run(args)) => args,
            Ok(ParsedArgs::Help) => {
                println!("{}", help_text(&program));
                std::process::exit(0);
            }
            Err(msg) => {
                eprintln!("{msg}\n\nRun {program} --help for more information.");
                std::process::exit(1);
            }
        }
    }

    pub fn validate(&mut self) -> Result<()> {
        if self.download_only && self.upload_only {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Cannot specify both --download-only and --upload-only",
            )));
        }
        if let Some(ref mut fmt) = self.format {
            *fmt = fmt.to_ascii_lowercase();
            if fmt != "json" && fmt != "csv" {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Invalid format. Supported formats: json, csv",
                )));
            }
        }
        // raw_socket.rs requires https:// for the TLS bypass download path
        let trimmed = self.server.trim_end_matches('/');
        if !trimmed.starts_with("https://") {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--server must start with https:// (raw download path requires TLS)",
            )));
        }
        self.server = trimmed.to_string();

        if self.udp_streams.is_some_and(|n| n == 0 || n > 64) {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--udp-streams must be between 1 and 64",
            )));
        }
        if let Some(rate) = self.udp_rate_mbps
            && !(rate.is_finite() && rate > 0.0)
        {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--udp-rate must be a positive number of Mbit/s",
            )));
        }
        if !self.udp_server.contains(':') {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--udp-server must be host:port",
            )));
        }

        // validate the cipher string parses (we still re-parse on demand via cipher())
        let cipher = match self.cipher.parse::<TlsCipher>() {
            _ if self.cipher.eq_ignore_ascii_case("auto") => return Ok(()),
            Ok(c) => c,
            Err(msg) => {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    msg,
                )));
            }
        };
        if !crate::tls::supports(cipher) {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--cipher aes128 needs a CPU with AES instructions in this tiny-tls build; use --cipher chacha20",
            )));
        }
        Ok(())
    }

    /// The --cipher choice, or None for auto
    pub fn cipher(&self) -> Option<TlsCipher> {
        if self.cipher.eq_ignore_ascii_case("auto") {
            return None;
        }
        // validate() guarantees this parses
        Some(self.cipher.parse().expect("cipher validated"))
    }
}
