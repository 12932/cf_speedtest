//! Picks the TLS implementation at compile time.
//!
//! rustls is used when the `rustls-tls` feature (on by default) is enabled and
//! `tiny-tls` is not. Otherwise the experimental hand-written client in
//! `tiny_tls` is used (ChaCha20-Poly1305 or AES-128-GCM), which does NOT verify
//! server certificates.
//! Both expose the same `TlsStream` and `connect`.

#[cfg(all(feature = "rustls-tls", not(feature = "tiny-tls")))]
mod imp {
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
    use std::io::{self, Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;

    use crate::args::TlsCipher;

    pub struct TlsStream(StreamOwned<ClientConnection, TcpStream>);

    impl TlsStream {
        /// The underlying socket, for reading raw encrypted bytes
        pub fn tcp(&mut self) -> &mut TcpStream {
            &mut self.0.sock
        }
    }

    impl Read for TlsStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for TlsStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    /// Bytes per second aws-lc seals as full-size TLS records with `cipher`, measured for
    /// about `budget`. This is the same AEAD call rustls makes per record.
    pub fn seal_rate(cipher: TlsCipher, budget: std::time::Duration) -> f64 {
        use aws_lc_rs::aead::{
            AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
        };
        let alg = match cipher {
            TlsCipher::Chacha20Poly1305 => &CHACHA20_POLY1305,
            TlsCipher::Aes128Gcm => &AES_128_GCM,
        };
        let key = LessSafeKey::new(
            UnboundKey::new(alg, &[0x5a; 32][..alg.key_len()]).expect("valid key length"),
        );
        // 16 KiB of data plus the inner content type byte, as rustls seals it
        let mut record = vec![0u8; 16384 + 1];
        let header = [23u8, 3, 3, 0x40, 0x11];
        let start = std::time::Instant::now();
        let mut bytes = 0usize;
        for seq in 0u64.. {
            let mut nonce = [0u8; 12];
            nonce[4..].copy_from_slice(&seq.to_be_bytes());
            let tag = key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(header),
                    &mut record,
                )
                .expect("seal");
            let _ = std::hint::black_box(tag);
            bytes += 16384;
            let elapsed = start.elapsed();
            if elapsed >= budget {
                return bytes as f64 / elapsed.as_secs_f64();
            }
        }
        unreachable!()
    }

    /// Whether this backend implements `cipher`
    pub fn supports(_cipher: TlsCipher) -> bool {
        true
    }

    /// Wrap `tcp` in a rustls client stream using the requested cipher.
    /// The handshake completes on first read or write.
    pub fn connect(tcp: TcpStream, host: &str, cipher: TlsCipher) -> io::Result<TlsStream> {
        let mut root_store = RootCertStore::empty();
        root_store.roots = webpki_roots::TLS_SERVER_ROOTS.to_vec();

        let config = ClientConfig::builder_with_provider(Arc::new(
            crate::agent::crypto_provider_for(cipher),
        ))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(root_store)
        .with_no_client_auth();

        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid server name"))?;
        let conn =
            ClientConnection::new(Arc::new(config), server_name).map_err(io::Error::other)?;
        Ok(TlsStream(StreamOwned::new(conn, tcp)))
    }
}

#[cfg(not(all(feature = "rustls-tls", not(feature = "tiny-tls"))))]
mod imp {
    use std::io;
    use std::net::TcpStream;

    use crate::args::TlsCipher;
    use crate::tiny_tls::Suite;
    pub use crate::tiny_tls::TlsStream;

    /// Whether this backend implements `cipher` at a usable speed. AES-128-GCM needs the
    /// CPU's AES instructions; the portable fallback is correct but far too slow to measure with.
    pub fn supports(cipher: TlsCipher) -> bool {
        match cipher {
            TlsCipher::Chacha20Poly1305 => true,
            TlsCipher::Aes128Gcm => crate::tiny_tls::aes_hardware_available(),
        }
    }

    /// Bytes per second tiny-tls seals as full-size records with `cipher`
    pub fn seal_rate(cipher: TlsCipher, budget: std::time::Duration) -> f64 {
        crate::tiny_tls::seal_rate(to_suite(cipher), budget)
    }

    fn to_suite(cipher: TlsCipher) -> Suite {
        match cipher {
            TlsCipher::Chacha20Poly1305 => Suite::Chacha20Poly1305,
            TlsCipher::Aes128Gcm => Suite::Aes128Gcm,
        }
    }

    /// Run the hand-written TLS 1.3 handshake
    pub fn connect(tcp: TcpStream, host: &str, cipher: TlsCipher) -> io::Result<TlsStream> {
        crate::tiny_tls::connect(tcp, host, to_suite(cipher))
    }
}

pub use imp::{TlsStream, connect, seal_rate, supports};
