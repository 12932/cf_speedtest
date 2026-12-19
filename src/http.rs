//! Minimal HTTP/1.1 client over TLS (tiny_tls, see tls.rs): just enough for the speedtest's
//! GET /meta, GET /cdn-cgi/trace and chunked POST /__up requests.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::args::TlsCipher;
use crate::{CONNECT_TIMEOUT_MILLIS, OUR_USER_AGENT};

pub use crate::tls::TlsStream;

/// Size of each chunk written for a streamed request body. Matches the
/// maximum TLS record size: larger chunks gain nothing, and since upload
/// progress is counted per chunk, smaller steps keep samples accurate.
const UPLOAD_CHUNK_SIZE: usize = 16 * 1024;
/// Refuse response header sections larger than this
const MAX_HEADER_BYTES: usize = 64 * 1024;

fn invalid_input(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

fn invalid_data(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Split an `https://host[:port]/path?query` URL into (host, port, path)
pub fn split_url(url: &str) -> io::Result<(&str, u16, &str)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| invalid_input("URL must be https"))?;
    let (authority, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse()
                .map_err(|_| invalid_input("Invalid port in URL"))?,
        ),
        None => (authority, 443),
    };
    if host.is_empty() {
        return Err(invalid_input("URL has no host"));
    }
    Ok((host, port, path))
}

/// Open a TCP connection and start TLS on it using the requested cipher
pub fn tls_connect(host: &str, port: u16, cipher: TlsCipher) -> io::Result<TlsStream> {
    let timeout = Duration::from_millis(CONNECT_TIMEOUT_MILLIS);

    let mut last_err = None;
    let mut tcp = None;
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = match tcp {
        Some(s) => s,
        None => {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "Host resolved to no addresses")
            }));
        }
    };
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    tcp.set_nodelay(true)?;

    crate::tls::connect(tcp, host, cipher)
}

/// A keep-alive HTTP/1.1 connection to one host. Reconnects on the next
/// request if the server asked to close the connection.
pub struct HttpClient {
    host: String,
    port: u16,
    cipher: TlsCipher,
    /// Socket read/write timeout once connected; None keeps the connect timeout
    io_timeout: Option<Duration>,
    stream: Option<BufReader<TlsStream>>,
}

/// How the response body is delimited
enum BodyFraming {
    Length(u64),
    Chunked,
    UntilClose,
}

impl HttpClient {
    /// `base_url` is `https://host[:port]`; any path is ignored
    pub fn new(base_url: &str, cipher: TlsCipher) -> io::Result<Self> {
        let (host, port, _) = split_url(base_url)?;
        Ok(HttpClient {
            host: host.to_string(),
            port,
            cipher,
            io_timeout: None,
            stream: None,
        })
    }

    /// After connecting, give up on any read or write that blocks this long
    pub fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = Some(timeout);
        self
    }

    fn stream(&mut self) -> io::Result<&mut BufReader<TlsStream>> {
        if self.stream.is_none() {
            let mut tls = tls_connect(&self.host, self.port, self.cipher)?;
            if let Some(t) = self.io_timeout {
                tls.tcp().set_read_timeout(Some(t))?;
                tls.tcp().set_write_timeout(Some(t))?;
            }
            self.stream = Some(BufReader::new(tls));
        }
        Ok(self.stream.as_mut().expect("just connected"))
    }

    fn request_head(&self, method: &str, path: &str, headers: &[(&str, &str)]) -> String {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {OUR_USER_AGENT}\r\nAccept: */*\r\n",
            self.host_header()
        );
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head
    }

    fn host_header(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// GET `path` and return the response body. Non-2xx statuses are errors.
    pub fn get(&mut self, path: &str, headers: &[(&str, &str)]) -> io::Result<Vec<u8>> {
        let mut head = self.request_head("GET", path, headers);
        head.push_str("\r\n");

        let result = (|| {
            let s = self.stream()?;
            s.get_mut().write_all(head.as_bytes())?;
            s.get_mut().flush()?;
            self.read_response()
        })();
        if result.is_err() {
            self.stream = None;
        }
        result
    }

    /// POST `path` streaming `body` with chunked transfer encoding, then read
    /// and discard the response. Non-2xx statuses are errors. If `abort` is set
    /// once the body is sent, the response is not waited for and the
    /// connection is dropped.
    pub fn post_chunked(
        &mut self,
        path: &str,
        headers: &[(&str, &str)],
        body: &mut impl Read,
        abort: Option<&AtomicBool>,
    ) -> io::Result<()> {
        let mut head = self.request_head("POST", path, headers);
        head.push_str("Transfer-Encoding: chunked\r\n\r\n");

        let result = (|| {
            let s = self.stream()?.get_mut();
            s.write_all(head.as_bytes())?;

            let mut buf = vec![0u8; UPLOAD_CHUNK_SIZE];
            loop {
                let n = body.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                s.write_all(format!("{n:x}\r\n").as_bytes())?;
                s.write_all(&buf[..n])?;
                s.write_all(b"\r\n")?;
            }
            s.write_all(b"0\r\n\r\n")?;
            s.flush()?;
            if abort.is_some_and(|a| a.load(Ordering::Relaxed)) {
                self.stream = None;
                return Ok(());
            }
            self.read_response().map(|_| ())
        })();
        if result.is_err() {
            self.stream = None;
        }
        result
    }

    /// Read one response (skipping any 1xx), returning its body
    fn read_response(&mut self) -> io::Result<Vec<u8>> {
        let s = self.stream.as_mut().expect("connected");

        let (status, framing, close) = loop {
            let mut header_bytes = 0usize;
            let status_line = read_line(s, &mut header_bytes)?;
            let status = parse_status(&status_line)?;

            let mut content_length = None;
            let mut chunked = false;
            let mut close = false;
            loop {
                let line = read_line(s, &mut header_bytes)?;
                if line.is_empty() {
                    break;
                }
                let Some((name, value)) = line.split_once(':') else {
                    return Err(invalid_data(format!("Malformed header line: {line}")));
                };
                let value = value.trim();
                if name.eq_ignore_ascii_case("content-length") {
                    content_length =
                        Some(value.parse::<u64>().map_err(|_| {
                            invalid_data(format!("Invalid Content-Length: {value}"))
                        })?);
                } else if name.eq_ignore_ascii_case("transfer-encoding") {
                    chunked = value.to_ascii_lowercase().contains("chunked");
                } else if name.eq_ignore_ascii_case("connection") {
                    close = value.eq_ignore_ascii_case("close");
                }
            }

            if (100..200).contains(&status) {
                continue; // informational, the real response follows
            }

            let framing = if status == 204 || status == 304 {
                BodyFraming::Length(0)
            } else if chunked {
                BodyFraming::Chunked
            } else if let Some(len) = content_length {
                BodyFraming::Length(len)
            } else {
                BodyFraming::UntilClose
            };
            break (status, framing, close);
        };

        let mut body = Vec::new();
        match framing {
            BodyFraming::Length(len) => {
                s.take(len).read_to_end(&mut body)?;
                if (body.len() as u64) < len {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Connection closed before full response body",
                    ));
                }
            }
            BodyFraming::Chunked => read_chunked(s, &mut body)?,
            BodyFraming::UntilClose => read_until_close(s, &mut body)?,
        }

        if close || matches!(framing, BodyFraming::UntilClose) {
            self.stream = None;
        }

        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!(
                "{}: status code {status}",
                self.host
            )));
        }
        Ok(body)
    }
}

/// Read a CRLF-terminated line (without the CRLF), bounded by MAX_HEADER_BYTES
fn read_line(s: &mut impl BufRead, total: &mut usize) -> io::Result<String> {
    let mut line = Vec::new();
    let limit = (MAX_HEADER_BYTES - *total) as u64 + 1;
    let n = s.by_ref().take(limit).read_until(b'\n', &mut line)?;
    *total += n;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Connection closed while reading response",
        ));
    }
    if *total > MAX_HEADER_BYTES || line.last() != Some(&b'\n') {
        return Err(invalid_data("Response headers too large".to_string()));
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| invalid_data("Non-UTF-8 response header".to_string()))
}

fn parse_status(line: &str) -> io::Result<u16> {
    let mut parts = line.splitn(3, ' ');
    match (parts.next(), parts.next()) {
        (Some(v), Some(code)) if v.starts_with("HTTP/1.") => code
            .parse()
            .map_err(|_| invalid_data(format!("Invalid status line: {line}"))),
        _ => Err(invalid_data(format!("Invalid status line: {line}"))),
    }
}

fn read_chunked(s: &mut impl BufRead, body: &mut Vec<u8>) -> io::Result<()> {
    loop {
        let mut header_bytes = 0;
        let size_line = read_line(s, &mut header_bytes)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = u64::from_str_radix(size_hex, 16)
            .map_err(|_| invalid_data(format!("Invalid chunk size: {size_line}")))?;
        if size == 0 {
            // skip trailers up to the final empty line
            let mut trailer_bytes = 0;
            while !read_line(s, &mut trailer_bytes)?.is_empty() {}
            return Ok(());
        }
        let start = body.len();
        s.take(size).read_to_end(body)?;
        if ((body.len() - start) as u64) < size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Connection closed mid-chunk",
            ));
        }
        let mut crlf_bytes = 0;
        if !read_line(s, &mut crlf_bytes)?.is_empty() {
            return Err(invalid_data("Missing CRLF after chunk".to_string()));
        }
    }
}

/// Read to EOF. Servers often close without a TLS close_notify, which tiny_tls
/// reports as UnexpectedEof: treat that as the end of the body.
fn read_until_close(s: &mut impl Read, body: &mut Vec<u8>) -> io::Result<()> {
    match s.read_to_end(body) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_url() {
        assert_eq!(
            split_url("https://speed.cloudflare.com").unwrap(),
            ("speed.cloudflare.com", 443, "/")
        );
        assert_eq!(
            split_url("https://a.example:8443/__down?measId=0").unwrap(),
            ("a.example", 8443, "/__down?measId=0")
        );
        assert!(split_url("http://a.example").is_err());
        assert!(split_url("https://").is_err());
        assert!(split_url("https://a.example:xx/").is_err());
    }

    #[test]
    fn test_parse_status() {
        assert_eq!(parse_status("HTTP/1.1 200 OK").unwrap(), 200);
        assert_eq!(parse_status("HTTP/1.1 100 Continue").unwrap(), 100);
        assert_eq!(parse_status("HTTP/1.0 404").unwrap(), 404);
        assert!(parse_status("garbage").is_err());
    }

    #[test]
    fn test_read_chunked() {
        let raw = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nX-Trailer: a\r\n\r\nNEXT";
        let mut r = BufReader::new(&raw[..]);
        let mut body = Vec::new();
        read_chunked(&mut r, &mut body).unwrap();
        assert_eq!(body, b"Wikipedia");
        // the reader is left at the start of the next response
        let mut rest = String::new();
        r.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "NEXT");
    }

    #[test]
    fn test_read_chunked_truncated() {
        let mut r = BufReader::new(&b"a\r\nshort"[..]);
        assert!(read_chunked(&mut r, &mut Vec::new()).is_err());
    }
}
