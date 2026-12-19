//! `--cipher auto`: pick the TLS cipher that encrypts fastest on this CPU.
//!
//! Only uploads care. Downloads read the raw encrypted bytes off the socket without decrypting
//! them, so the cipher costs the client nothing there. The upload cost is the client encrypting
//! records, which is a pure CPU question, so this times tiny_tls sealing 16 KiB records in memory.
//!
//! It runs on a background thread while the latency and metadata probes wait on the network.

use std::thread::JoinHandle;
use std::time::Duration;

use crate::args::TlsCipher;

/// Time per cipher per round: 2 rounds x 2 ciphers x 2 ms = 8 ms in all. Alternating rounds
/// spread CPU clock ramp-up evenly over both ciphers; each keeps its best round.
const SLICE: Duration = Duration::from_millis(2);
const ROUNDS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Reason {
    /// Chosen with --cipher
    Fixed,
    /// Download-only run: the cipher makes no difference, so nothing was measured
    DownloadOnly,
    /// Measured; encryption speeds in bytes per second on one core
    Measured { chacha: f64, aes: Option<f64> },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Pick {
    pub cipher: TlsCipher,
    pub reason: Reason,
}

/// Start choosing. `fixed` is the --cipher value, `None` for auto. On a single-core machine the
/// benchmark runs right here, before the latency probes, so it cannot disturb them.
pub fn start(fixed: Option<TlsCipher>, download_only: bool) -> JoinHandle<Pick> {
    let decide = move || match fixed {
        Some(cipher) => Pick {
            cipher,
            reason: Reason::Fixed,
        },
        None if download_only => Pick {
            cipher: TlsCipher::Chacha20Poly1305,
            reason: Reason::DownloadOnly,
        },
        None => benchmark(),
    };
    let single_core = std::thread::available_parallelism().map_or(true, |n| n.get() == 1);
    if single_core && fixed.is_none() {
        let pick = decide();
        return std::thread::spawn(move || pick);
    }
    std::thread::spawn(decide)
}

fn benchmark() -> Pick {
    let aes_usable = crate::tls::supports(TlsCipher::Aes128Gcm);
    let mut chacha = 0f64;
    let mut aes = 0f64;
    for _ in 0..ROUNDS {
        chacha = chacha.max(crate::tls::seal_rate(TlsCipher::Chacha20Poly1305, SLICE));
        if aes_usable {
            aes = aes.max(crate::tls::seal_rate(TlsCipher::Aes128Gcm, SLICE));
        }
    }
    Pick {
        cipher: choose(chacha, aes_usable.then_some(aes)),
        reason: Reason::Measured {
            chacha,
            aes: aes_usable.then_some(aes),
        },
    }
}

/// AES only when it was measured and came out ahead
pub fn choose(chacha: f64, aes: Option<f64>) -> TlsCipher {
    match aes {
        Some(aes) if aes > chacha => TlsCipher::Aes128Gcm,
        _ => TlsCipher::Chacha20Poly1305,
    }
}
