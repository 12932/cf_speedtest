//! EXPERIMENTAL hand-written TLS 1.3 client (RFC 8446).
//!
//! Supports X25519 key exchange with either TLS_CHACHA20_POLY1305_SHA256 or
//! TLS_AES_128_GCM_SHA256 (one suite is offered per connection).
//!
//! INSECURE: the server's certificate is never checked, so anyone able to
//! intercept the connection can impersonate the server. The traffic is
//! still encrypted, and the server's Finished message is verified, but
//! that only proves we share keys with *someone*. Fine for pushing bytes
//! at a speed test server, wrong for anything that matters.

mod aes_gcm;
mod chacha;
mod rand;
mod sha256;
mod x25519;

use std::io::{self, Read, Write};
use std::net::TcpStream;

use sha256::{Sha256, expand_label, expand_label32, hkdf_extract, hmac, sha256};

const CONTENT_CCS: u8 = 20;
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APP_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_REQUEST: u8 = 13;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_KEY_UPDATE: u8 = 24;

const TLS13_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS13_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const GROUP_X25519: u16 = 0x001d;

/// Largest plaintext in one record
const MAX_FRAGMENT: usize = 16384;
/// Largest encrypted record body TLS 1.3 allows
const MAX_CIPHERTEXT: usize = MAX_FRAGMENT + 256;

/// ServerHello.random of a HelloRetryRequest: SHA-256 of "HelloRetryRequest"
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn proto_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("TLS: {}", msg.into()))
}

/// The cipher suite to offer. Both use SHA-256, so the key schedule is the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    Chacha20Poly1305,
    Aes128Gcm,
}

impl Suite {
    fn code(self) -> u16 {
        match self {
            Suite::Chacha20Poly1305 => TLS13_CHACHA20_POLY1305_SHA256,
            Suite::Aes128Gcm => TLS13_AES_128_GCM_SHA256,
        }
    }
}

/// Whether AES-128-GCM runs on this CPU's AES instructions (it works without them, slowly)
pub fn aes_hardware_available() -> bool {
    aes_gcm::hardware_available()
}

/// Bytes per second this suite seals as full-size records, measured for about `budget`
pub fn seal_rate(suite: Suite, budget: std::time::Duration) -> f64 {
    let mut keys = DirectionKeys::new(suite, [0x5a; 32]);
    let record = [0u8; MAX_FRAGMENT];
    let start = std::time::Instant::now();
    let mut bytes = 0usize;
    loop {
        std::hint::black_box(keys.seal(CONTENT_APP_DATA, std::hint::black_box(&record)));
        bytes += MAX_FRAGMENT;
        let elapsed = start.elapsed();
        if elapsed >= budget {
            return bytes as f64 / elapsed.as_secs_f64();
        }
    }
}

enum Aead {
    Chacha([u8; 32]),
    Aes(Box<aes_gcm::Aes128Gcm>),
}

/// Keys for one direction of traffic
struct DirectionKeys {
    suite: Suite,
    secret: [u8; 32],
    aead: Aead,
    iv: [u8; 12],
    seq: u64,
}

impl DirectionKeys {
    fn new(suite: Suite, secret: [u8; 32]) -> Self {
        let aead = match suite {
            Suite::Chacha20Poly1305 => Aead::Chacha(expand_label32(&secret, b"key", b"")),
            Suite::Aes128Gcm => {
                let mut key = [0u8; 16];
                expand_label(&secret, b"key", b"", &mut key);
                Aead::Aes(Box::new(aes_gcm::Aes128Gcm::new(&key)))
            }
        };
        let mut iv = [0u8; 12];
        expand_label(&secret, b"iv", b"", &mut iv);
        DirectionKeys {
            suite,
            secret,
            aead,
            iv,
            seq: 0,
        }
    }

    /// Per-record nonce: the IV XOR the 64-bit sequence number
    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        for (n, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *n ^= s;
        }
        self.seq += 1;
        nonce
    }

    /// Move to the next generation of keys (KeyUpdate)
    fn update(&mut self) {
        *self = DirectionKeys::new(
            self.suite,
            expand_label32(&self.secret, b"traffic upd", b""),
        );
    }

    /// Build an encrypted record carrying `data` as `content_type`
    fn seal(&mut self, content_type: u8, data: &[u8]) -> Vec<u8> {
        let len = data.len() + 1 + 16;
        let mut rec = Vec::with_capacity(5 + len);
        rec.extend_from_slice(&[CONTENT_APP_DATA, 3, 3]);
        rec.extend_from_slice(&(len as u16).to_be_bytes());
        rec.extend_from_slice(data);
        rec.push(content_type);
        let nonce = self.next_nonce();
        let (header, body) = rec.split_at_mut(5);
        let tag = match &self.aead {
            Aead::Chacha(key) => chacha::seal(key, &nonce, header, body),
            Aead::Aes(gcm) => gcm.seal(&nonce, header, body),
        };
        rec.extend_from_slice(&tag);
        rec
    }

    /// Decrypt a record body in place; returns the inner content type and plaintext
    fn open(&mut self, header: &[u8; 5], mut body: Vec<u8>) -> io::Result<(u8, Vec<u8>)> {
        if body.len() < 17 {
            return Err(proto_err("encrypted record too short"));
        }
        let tag = body.split_off(body.len() - 16);
        let nonce = self.next_nonce();
        let ok = match &self.aead {
            Aead::Chacha(key) => chacha::open(key, &nonce, header, &mut body, &tag),
            Aead::Aes(gcm) => gcm.open(&nonce, header, &mut body, &tag),
        };
        if !ok {
            return Err(proto_err("bad record MAC"));
        }
        // strip zero padding; the last non-zero byte is the real content type
        while body.last() == Some(&0) {
            body.pop();
        }
        let content_type = body
            .pop()
            .ok_or_else(|| proto_err("record has no content type"))?;
        Ok((content_type, body))
    }
}

fn read_record(tcp: &mut TcpStream) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    tcp.read_exact(&mut header)?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_CIPHERTEXT {
        return Err(proto_err("record too large"));
    }
    let mut body = vec![0u8; len];
    tcp.read_exact(&mut body)?;
    Ok((header, body))
}

fn alert_err(body: &[u8]) -> io::Error {
    let desc = body.get(1).copied().unwrap_or(0);
    let name = match desc {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        40 => "handshake_failure",
        47 => "illegal_parameter",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        80 => "internal_error",
        109 => "missing_extension",
        112 => "unrecognized_name",
        120 => "no_application_protocol",
        _ => "alert",
    };
    proto_err(format!("server sent {name} ({desc})"))
}

/// Collects handshake bytes and splits them into whole messages
#[derive(Default)]
struct HandshakeBuffer {
    buf: Vec<u8>,
}

impl HandshakeBuffer {
    /// Next complete message, including its 4-byte header
    fn next(&mut self) -> Option<Vec<u8>> {
        if self.buf.len() < 4 {
            return None;
        }
        let len = u32::from_be_bytes([0, self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if self.buf.len() < 4 + len {
            return None;
        }
        let rest = self.buf.split_off(4 + len);
        Some(std::mem::replace(&mut self.buf, rest))
    }
}

/// Bounds-checked reader over a byte slice
struct Cursor<'a> {
    b: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(proto_err("message truncated"));
        }
        let (head, tail) = self.b.split_at(n);
        self.b = tail;
        Ok(head)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
}

fn put_u16(v: &mut Vec<u8>, n: usize) {
    v.extend_from_slice(&(n as u16).to_be_bytes());
}

fn handshake_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![msg_type];
    m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    m.extend_from_slice(body);
    m
}

fn client_hello(
    host: &str,
    suite: Suite,
    random: &[u8; 32],
    session_id: &[u8; 32],
    key: &[u8; 32],
) -> Vec<u8> {
    let mut ext = Vec::new();

    // server_name, which must not carry an IP address
    if host.parse::<std::net::IpAddr>().is_err() {
        let h = host.as_bytes();
        put_u16(&mut ext, 0x0000);
        put_u16(&mut ext, h.len() + 5);
        put_u16(&mut ext, h.len() + 3);
        ext.push(0); // host_name
        put_u16(&mut ext, h.len());
        ext.extend_from_slice(h);
    }

    // supported_groups: x25519 only
    put_u16(&mut ext, 0x000a);
    put_u16(&mut ext, 4);
    put_u16(&mut ext, 2);
    put_u16(&mut ext, GROUP_X25519 as usize);

    // signature_algorithms: we never check the signature, so offer everything
    // common and let the server pick whatever its certificate needs
    let algs: [u16; 10] = [
        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807,
    ];
    put_u16(&mut ext, 0x000d);
    put_u16(&mut ext, 2 + 2 * algs.len());
    put_u16(&mut ext, 2 * algs.len());
    for a in algs {
        put_u16(&mut ext, a as usize);
    }

    // supported_versions: TLS 1.3 only
    put_u16(&mut ext, 0x002b);
    put_u16(&mut ext, 3);
    ext.push(2);
    put_u16(&mut ext, 0x0304);

    // key_share: one x25519 share
    put_u16(&mut ext, 0x0033);
    put_u16(&mut ext, 2 + 4 + 32);
    put_u16(&mut ext, 4 + 32);
    put_u16(&mut ext, GROUP_X25519 as usize);
    put_u16(&mut ext, 32);
    ext.extend_from_slice(key);

    // ALPN: http/1.1
    put_u16(&mut ext, 0x0010);
    put_u16(&mut ext, 11);
    put_u16(&mut ext, 9);
    ext.push(8);
    ext.extend_from_slice(b"http/1.1");

    let mut body = Vec::with_capacity(128 + ext.len());
    body.extend_from_slice(&[3, 3]); // legacy_version TLS 1.2
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id); // a random legacy session id keeps middleboxes happy
    put_u16(&mut body, 2);
    put_u16(&mut body, suite.code() as usize);
    body.extend_from_slice(&[1, 0]); // compression: null only
    put_u16(&mut body, ext.len());
    body.extend_from_slice(&ext);

    handshake_message(HS_CLIENT_HELLO, &body)
}

/// Check a ServerHello (without its 4-byte header) and return the server's x25519 share
fn parse_server_hello(body: &[u8], suite: Suite) -> io::Result<[u8; 32]> {
    let mut c = Cursor { b: body };
    c.u16()?; // legacy_version
    if c.take(32)? == HRR_RANDOM {
        return Err(proto_err(
            "server sent HelloRetryRequest (x25519 not accepted?)",
        ));
    }
    let sid_len = c.u8()? as usize;
    c.take(sid_len)?;
    if c.u16()? != suite.code() {
        return Err(proto_err("server picked a cipher suite we did not offer"));
    }
    c.u8()?; // compression

    let ext_len = c.u16()? as usize;
    let mut exts = Cursor {
        b: c.take(ext_len)?,
    };
    let mut version_ok = false;
    let mut share = None;
    while !exts.b.is_empty() {
        let ext_type = exts.u16()?;
        let len = exts.u16()? as usize;
        let mut data = Cursor { b: exts.take(len)? };
        match ext_type {
            0x002b => version_ok = data.u16()? == 0x0304,
            0x0033 => {
                if data.u16()? != GROUP_X25519 || data.u16()? != 32 {
                    return Err(proto_err("server key share is not x25519"));
                }
                share = Some(<[u8; 32]>::try_from(data.take(32)?).expect("32 bytes"));
            }
            _ => {}
        }
    }
    if !version_ok {
        return Err(proto_err("server does not speak TLS 1.3"));
    }
    share.ok_or_else(|| proto_err("server sent no key share"))
}

pub struct TlsStream {
    tcp: TcpStream,
    rx: DirectionKeys,
    tx: DirectionKeys,
    plaintext: Vec<u8>,
    pos: usize,
    closed: bool,
}

/// Run the TLS 1.3 handshake over `tcp`
pub fn connect(mut tcp: TcpStream, host: &str, suite: Suite) -> io::Result<TlsStream> {
    let mut random = [0u8; 96];
    rand::fill(&mut random)?;
    let secret: [u8; 32] = random[..32].try_into().expect("32 bytes");
    let client_random: [u8; 32] = random[32..64].try_into().expect("32 bytes");
    let session_id: [u8; 32] = random[64..].try_into().expect("32 bytes");

    let ch = client_hello(
        host,
        suite,
        &client_random,
        &session_id,
        &x25519::public_key(&secret),
    );
    let mut transcript = Sha256::new();
    transcript.update(&ch);
    let mut rec = vec![CONTENT_HANDSHAKE, 3, 1];
    put_u16(&mut rec, ch.len());
    rec.extend_from_slice(&ch);
    tcp.write_all(&rec)?;

    // ServerHello arrives in plaintext
    let mut hs = HandshakeBuffer::default();
    let sh = loop {
        if let Some(msg) = hs.next() {
            break msg;
        }
        let (header, body) = read_record(&mut tcp)?;
        match header[0] {
            CONTENT_HANDSHAKE => hs.buf.extend_from_slice(&body),
            CONTENT_ALERT => return Err(alert_err(&body)),
            _ => return Err(proto_err("unexpected record before ServerHello")),
        }
    };
    if sh[0] != HS_SERVER_HELLO {
        return Err(proto_err("expected ServerHello"));
    }
    let server_share = parse_server_hello(&sh[4..], suite)?;
    transcript.update(&sh);

    let shared = x25519::x25519(&secret, &server_share);
    if shared == [0u8; 32] {
        return Err(proto_err("server key share is a low-order point"));
    }

    // key schedule, RFC 8446 7.1
    let zeros = [0u8; 32];
    let empty_hash = sha256(b"");
    let early_secret = hkdf_extract(&zeros, &zeros);
    let handshake_secret = hkdf_extract(
        &expand_label32(&early_secret, b"derived", &empty_hash),
        &shared,
    );
    let hello_hash = transcript.clone().finalize();
    let client_hs = expand_label32(&handshake_secret, b"c hs traffic", &hello_hash);
    let server_hs = expand_label32(&handshake_secret, b"s hs traffic", &hello_hash);
    let master_secret = hkdf_extract(
        &expand_label32(&handshake_secret, b"derived", &empty_hash),
        &zeros,
    );

    let mut rx = DirectionKeys::new(suite, server_hs);
    let mut tx = DirectionKeys::new(suite, client_hs);

    // the rest of the server's flight is encrypted
    loop {
        let msg = match hs.next() {
            Some(m) => m,
            None => {
                let (header, body) = read_record(&mut tcp)?;
                match header[0] {
                    CONTENT_CCS => continue, // compatibility noise, ignored
                    CONTENT_ALERT => return Err(alert_err(&body)),
                    CONTENT_APP_DATA => {}
                    _ => return Err(proto_err("unexpected plaintext record")),
                }
                let (inner, plain) = rx.open(&header, body)?;
                match inner {
                    CONTENT_HANDSHAKE => hs.buf.extend_from_slice(&plain),
                    CONTENT_ALERT => return Err(alert_err(&plain)),
                    _ => return Err(proto_err("unexpected record during handshake")),
                }
                continue;
            }
        };
        match msg[0] {
            // NOT VERIFIED: the certificate chain and its signature are skipped
            HS_ENCRYPTED_EXTENSIONS | HS_CERTIFICATE | HS_CERTIFICATE_VERIFY => {
                transcript.update(&msg);
            }
            HS_CERTIFICATE_REQUEST => {
                return Err(proto_err("server wants a client certificate"));
            }
            HS_FINISHED => {
                let finished_key = expand_label32(&server_hs, b"finished", b"");
                let expected = hmac(&finished_key, &[&transcript.clone().finalize()]);
                if msg[4..] != expected {
                    return Err(proto_err("server Finished does not verify"));
                }
                transcript.update(&msg);
                break;
            }
            other => return Err(proto_err(format!("unexpected handshake message {other}"))),
        }
    }

    let server_done_hash = transcript.clone().finalize();
    let client_app = expand_label32(&master_secret, b"c ap traffic", &server_done_hash);
    let server_app = expand_label32(&master_secret, b"s ap traffic", &server_done_hash);

    // our Finished, preceded by the dummy ChangeCipherSpec that middlebox
    // compatibility mode expects
    let finished_key = expand_label32(&client_hs, b"finished", b"");
    let verify_data = hmac(&finished_key, &[&server_done_hash]);
    let mut flight = vec![CONTENT_CCS, 3, 3, 0, 1, 1];
    flight.extend_from_slice(&tx.seal(
        CONTENT_HANDSHAKE,
        &handshake_message(HS_FINISHED, &verify_data),
    ));
    tcp.write_all(&flight)?;

    rx = DirectionKeys::new(suite, server_app);
    tx = DirectionKeys::new(suite, client_app);
    Ok(TlsStream {
        tcp,
        rx,
        tx,
        plaintext: Vec::new(),
        pos: 0,
        closed: false,
    })
}

impl TlsStream {
    /// The underlying socket, for reading raw encrypted bytes
    pub fn tcp(&mut self) -> &mut TcpStream {
        &mut self.tcp
    }

    /// Handle post-handshake messages: session tickets are ignored, key updates applied
    fn post_handshake(&mut self, data: &[u8]) -> io::Result<()> {
        let mut c = Cursor { b: data };
        while !c.b.is_empty() {
            let msg_type = c.u8()?;
            let len = u32::from_be_bytes([0, c.u8()?, c.u8()?, c.u8()?]) as usize;
            let body = c.take(len)?;
            match msg_type {
                HS_NEW_SESSION_TICKET => {}
                HS_KEY_UPDATE => {
                    self.rx.update();
                    if body.first() == Some(&1) {
                        // the server asked us to update our keys too
                        let msg = handshake_message(HS_KEY_UPDATE, &[0]);
                        let rec = self.tx.seal(CONTENT_HANDSHAKE, &msg);
                        self.tcp.write_all(&rec)?;
                        self.tx.update();
                    }
                }
                other => {
                    return Err(proto_err(format!(
                        "unexpected post-handshake message {other}"
                    )));
                }
            }
        }
        Ok(())
    }
}

impl Read for TlsStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.plaintext.len() {
            if self.closed {
                return Ok(0);
            }
            // a peer closing without close_notify surfaces as UnexpectedEof, like rustls
            let (header, body) = read_record(&mut self.tcp)?;
            match header[0] {
                CONTENT_APP_DATA => {}
                CONTENT_CCS => continue,
                CONTENT_ALERT => return Err(alert_err(&body)),
                _ => return Err(proto_err("unexpected plaintext record")),
            }
            let (inner, plain) = self.rx.open(&header, body)?;
            match inner {
                CONTENT_APP_DATA => {
                    self.plaintext = plain;
                    self.pos = 0;
                }
                CONTENT_HANDSHAKE => self.post_handshake(&plain)?,
                CONTENT_ALERT if plain.get(1) == Some(&0) => self.closed = true,
                CONTENT_ALERT => return Err(alert_err(&plain)),
                _ => return Err(proto_err("unexpected record type")),
            }
        }
        let n = out.len().min(self.plaintext.len() - self.pos);
        out[..n].copy_from_slice(&self.plaintext[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for chunk in buf.chunks(MAX_FRAGMENT) {
            let rec = self.tx.seal(CONTENT_APP_DATA, chunk);
            self.tcp.write_all(&rec)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    pub fn hex32(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    #[test]
    fn record_roundtrip() {
        let secret = [7u8; 32];
        for suite in [Suite::Chacha20Poly1305, Suite::Aes128Gcm] {
            let mut tx = DirectionKeys::new(suite, secret);
            let mut rx = DirectionKeys::new(suite, secret);
            let zeros = [0u8; 300]; // trailing zeros in the data must survive padding removal
            for msg in [&b"hello"[..], &b""[..], &zeros[..]] {
                let rec = tx.seal(CONTENT_APP_DATA, msg);
                let header: [u8; 5] = rec[..5].try_into().unwrap();
                let (inner, plain) = rx.open(&header, rec[5..].to_vec()).unwrap();
                assert_eq!(inner, CONTENT_APP_DATA);
                assert_eq!(plain, msg);
            }
            // a record replayed with the wrong sequence number must fail
            let rec = tx.seal(CONTENT_APP_DATA, b"x");
            let header: [u8; 5] = rec[..5].try_into().unwrap();
            let mut stale = DirectionKeys::new(suite, secret);
            assert!(stale.open(&header, rec[5..].to_vec()).is_err());
            // and so must one opened with the other suite's keys
            let other = match suite {
                Suite::Chacha20Poly1305 => Suite::Aes128Gcm,
                Suite::Aes128Gcm => Suite::Chacha20Poly1305,
            };
            let rec = DirectionKeys::new(suite, secret).seal(CONTENT_APP_DATA, b"x");
            let header: [u8; 5] = rec[..5].try_into().unwrap();
            let mut wrong = DirectionKeys::new(other, secret);
            assert!(wrong.open(&header, rec[5..].to_vec()).is_err());
        }
    }

    #[test]
    fn handshake_buffer_splits_messages() {
        let mut hs = HandshakeBuffer::default();
        hs.buf.extend_from_slice(&[8, 0, 0, 2, 0xaa]);
        assert!(hs.next().is_none());
        hs.buf.extend_from_slice(&[0xbb, 20, 0, 0, 0]);
        assert_eq!(hs.next().unwrap(), vec![8, 0, 0, 2, 0xaa, 0xbb]);
        assert_eq!(hs.next().unwrap(), vec![20, 0, 0, 0]);
        assert!(hs.next().is_none());
    }

    #[test]
    fn client_hello_is_well_formed() {
        for (suite, code) in [
            (Suite::Chacha20Poly1305, 0x1303),
            (Suite::Aes128Gcm, 0x1301),
        ] {
            let ch = client_hello("example.com", suite, &[1; 32], &[2; 32], &[3; 32]);
            assert_eq!(ch[0], HS_CLIENT_HELLO);
            let len = u32::from_be_bytes([0, ch[1], ch[2], ch[3]]) as usize;
            assert_eq!(len, ch.len() - 4);
            let mut c = Cursor { b: &ch[4..] };
            assert_eq!(c.u16().unwrap(), 0x0303);
            c.take(32).unwrap();
            assert_eq!(c.u8().unwrap(), 32);
            c.take(32).unwrap();
            assert_eq!(c.u16().unwrap(), 2);
            assert_eq!(c.u16().unwrap(), code);
            c.take(2).unwrap();
            let ext_len = c.u16().unwrap() as usize;
            assert_eq!(ext_len, c.b.len());
            // walk every extension to prove the lengths add up
            let mut types = Vec::new();
            while !c.b.is_empty() {
                types.push(c.u16().unwrap());
                let l = c.u16().unwrap() as usize;
                c.take(l).unwrap();
            }
            assert_eq!(types, [0x0000, 0x000a, 0x000d, 0x002b, 0x0033, 0x0010]);
        }
    }
}

/// Encryption throughput for both suites. Run with:
/// cargo test --release --no-default-features seal_throughput -- --ignored --nocapture
#[cfg(test)]
#[test]
#[ignore]
fn seal_throughput() {
    for suite in [Suite::Chacha20Poly1305, Suite::Aes128Gcm] {
        let mut tx = DirectionKeys::new(suite, [9u8; 32]);
        let chunk = vec![0u8; MAX_FRAGMENT];
        let total = 512 * 1024 * 1024;
        let start = std::time::Instant::now();
        let mut sink = 0u8;
        for _ in 0..total / MAX_FRAGMENT {
            sink ^= tx.seal(CONTENT_APP_DATA, &chunk)[5];
        }
        let secs = start.elapsed().as_secs_f64();
        println!(
            "{suite:?} seal: {:.0} MiB/s ({:.2} Gbit/s) on one core [{sink}]",
            total as f64 / secs / 1048576.0,
            total as f64 * 8.0 / secs / 1e9
        );
    }
}
