use std::io::{Read, Write};

use crate::OUR_USER_AGENT;
use crate::args::TlsCipher;
use crate::http::{TlsStream, split_url, tls_connect};

pub struct RawDownloadConnection {
    // Keep the TLS session alive, but read encrypted bytes straight from its socket
    stream: TlsStream,
}

impl RawDownloadConnection {
    /// Establish connection, perform TLS handshake, send HTTP request
    /// After this, the connection is ready to read raw encrypted bytes from socket
    pub fn connect(url: &str, bytes_to_request: usize, cipher: TlsCipher) -> std::io::Result<Self> {
        let (host, port, path) = split_url(url)?;
        let mut stream = tls_connect(host, port, cipher)?;

        let host_header = if port == 443 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };

        // Send HTTP request through TLS. Writing completes the TLS handshake first.
        let http_request = format!(
            "GET {path}&bytes={bytes_to_request} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             User-Agent: {OUR_USER_AGENT}\r\n\
             Connection: close\r\n\
             \r\n"
        );
        stream.write_all(http_request.as_bytes())?;
        stream.flush()?;

        // Now we're ready to read raw encrypted bytes directly from the socket
        // We don't parse headers - just read raw TCP data for bandwidth measurement
        Ok(Self { stream })
    }

    /// Read raw encrypted TLS record bytes directly from the TCP socket
    /// This completely bypasses TLS decryption for maximum performance
    /// How long a read may block before returning WouldBlock/TimedOut
    pub fn set_read_timeout(&mut self, timeout: std::time::Duration) -> std::io::Result<()> {
        self.stream.tcp().set_read_timeout(Some(timeout))
    }

    pub fn read_encrypted_bytes(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // Read directly from TCP socket, getting encrypted TLS records
        // This is the raw wire data including TLS record headers, encrypted payload, and MAC tags
        self.stream.tcp().read(buf)
    }
}
