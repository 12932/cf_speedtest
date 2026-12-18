use rustls::crypto::CryptoProvider;

use crate::args::TlsCipher;

pub fn crypto_provider_for(cipher: TlsCipher) -> CryptoProvider {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let target = match cipher {
        TlsCipher::Chacha20Poly1305 => rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        TlsCipher::Aes128Gcm => rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
    };
    CryptoProvider {
        cipher_suites: vec![
            *provider
                .cipher_suites
                .iter()
                .find(|&&cs| cs.suite() == target)
                .expect("requested TLS 1.3 cipher suite not available in aws-lc-rs provider"),
        ],
        ..provider
    }
}
