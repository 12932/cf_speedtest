//! The bridge between the rest of the program and the hand-written TLS 1.3 client in
//! `tiny_tls`: maps `--cipher` onto its suites.

use std::io;
use std::net::TcpStream;
use std::time::Duration;

use crate::args::TlsCipher;
use crate::tiny_tls::Suite;
pub use crate::tiny_tls::TlsStream;

/// Whether `cipher` runs at a usable speed here. AES-128-GCM needs the CPU's AES instructions;
/// the portable fallback is correct but far too slow to measure with.
pub fn supports(cipher: TlsCipher) -> bool {
    match cipher {
        TlsCipher::Chacha20Poly1305 => true,
        TlsCipher::Aes128Gcm => crate::tiny_tls::aes_hardware_available(),
    }
}

/// Bytes per second `cipher` seals as full-size records, measured for about `budget`
pub fn seal_rate(cipher: TlsCipher, budget: Duration) -> f64 {
    crate::tiny_tls::seal_rate(to_suite(cipher), budget)
}

/// Run the TLS 1.3 handshake over `tcp`
pub fn connect(tcp: TcpStream, host: &str, cipher: TlsCipher) -> io::Result<TlsStream> {
    crate::tiny_tls::connect(tcp, host, to_suite(cipher))
}

fn to_suite(cipher: TlsCipher) -> Suite {
    match cipher {
        TlsCipher::Chacha20Poly1305 => Suite::Chacha20Poly1305,
        TlsCipher::Aes128Gcm => Suite::Aes128Gcm,
    }
}
