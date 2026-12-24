//! Minimal RFB (VNC) client for Apple Screen Sharing.
//!
//! Speaks RFB 003.889 with ARD security type 30 (Diffie-Hellman + MD5 key +
//! AES-128-ECB credentials), requests a little-endian BGRX pixel format and
//! Raw encodings only, and captures RGB frames. A reader thread continuously
//! consumes server messages into a shared framebuffer; input and update
//! requests are written through a mutex-guarded clone of the stream.
//!
//! Protocol behaviour is ported from `prototypes/lab-connect.py`.

#![forbid(unsafe_code)]

#[cfg(test)]
use aes::cipher::BlockDecrypt;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use md5::{Digest, Md5};
use num_bigint::BigUint;
use num_traits::One;
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// RFB version announced to the server.
const CLIENT_VERSION: &[u8; 12] = b"RFB 003.889\n";
/// X keysyms for the named modifier keys (Command is Super_L, verified on
/// the target; deliberately not Meta).
const KEYSYM_SHIFT_L: u32 = 0xFFE1;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn set_stream_timeouts(stream: &TcpStream, timeout: Option<Duration>) -> Result<(), Error> {
    stream.set_read_timeout(timeout).map_err(Error::Io)?;
    stream.set_write_timeout(timeout).map_err(Error::Io)?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("auth failed: {0}")]
    AuthFailed(String),
    #[error("refused: {0}")]
    Refused(String),
    #[error("timeout: {0}")]
    Timeout(&'static str),
    #[error("closed")]
    Closed,
}

/// Login credentials for ARD authentication. The password never appears in
/// `Debug` output.
pub struct Credentials {
    pub user: String,
    pub password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A captured framebuffer, tightly packed RGB8 (`rgb.len() == width*height*3`).
#[derive(Clone, Debug, PartialEq)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
}

impl Frame {
    /// Encode as PNG, downscaled by integer `scale` (1 = full size) using
    /// nearest-neighbour sampling of every `scale`-th pixel, starting at
    /// (0,0) — matching Python's `fb[::scale, ::scale]`. `scale` of 0 is
    /// treated as 1.
    pub fn to_png(&self, scale: u32) -> Vec<u8> {
        if self.width == 0 || self.height == 0 {
            return Vec::new();
        }
        let scale = u64::from(scale.max(1));
        let out_w = u64::from(self.width).div_ceil(scale);
        let out_h = u64::from(self.height).div_ceil(scale);
        let mut scaled = vec![0u8; (out_w * out_h * 3) as usize];
        for oy in 0..out_h {
            let sy = (oy * scale) as usize;
            for ox in 0..out_w {
                let sx = (ox * scale) as usize;
                let src = (sy * self.width as usize + sx) * 3;
                let dst = ((oy * out_w + ox) * 3) as usize;
                if src + 3 <= self.rgb.len() {
                    scaled[dst..dst + 3].copy_from_slice(&self.rgb[src..src + 3]);
                }
            }
        }
        let mut out: Vec<u8> = Vec::new();
        let encode = (|| -> Result<(), png::EncodingError> {
            let mut encoder = png::Encoder::new(&mut out, out_w as u32, out_h as u32);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header()?;
            writer.write_image_data(&scaled)?;
            drop(writer);
            Ok(())
        })();
        if encode.is_err() {
            return Vec::new();
        }
        out
    }

    /// Fraction of pixels with any channel > 8 (i.e. not (near-)black).
    pub fn nonblack_fraction(&self) -> f64 {
        let total = self.rgb.len() / 3;
        if total == 0 {
            return 0.0;
        }
        let lit = self
            .rgb
            .as_chunks::<3>()
            .0
            .iter()
            .filter(|px| px[0] > 8 || px[1] > 8 || px[2] > 8)
            .count();
        lit as f64 / total as f64
    }

    /// Pixel at (x, y) as [R, G, B]; [0, 0, 0] when out of bounds.
    pub fn pixel(&self, x: u32, y: u32) -> [u8; 3] {
        if x >= self.width || y >= self.height {
            return [0, 0, 0];
        }
        let idx = ((y * self.width + x) * 3) as usize;
        match self.rgb.get(idx..idx + 3) {
            Some(px) => [px[0], px[1], px[2]],
            None => [0, 0, 0],
        }
    }
}

/// Resolve a key name (case-insensitive) or a single ASCII character to an
/// X keysym. Named keys include Command/Super_L, Option/Alt_L, Control_L,
/// Shift_L, Return, Tab, Escape, BackSpace, Delete, arrows, Home, End,
/// PageUp, PageDown, Space and F1–F12.
pub fn keysym(name: &str) -> Option<u32> {
    let lower = name.to_ascii_lowercase();
    let named = match lower.as_str() {
        "command" | "super" | "super_l" | "cmd" => Some(0xFFEB),
        "meta" => Some(0xFFE7),
        "option" | "alt" | "alt_l" => Some(0xFFE9),
        "control" | "control_l" | "ctrl" => Some(0xFFE3),
        "shift" | "shift_l" => Some(0xFFE1),
        "return" | "enter" => Some(0xFF0D),
        "tab" => Some(0xFF09),
        "escape" | "esc" => Some(0xFF1B),
        "backspace" => Some(0xFF08),
        "delete" | "del" => Some(0xFFFF),
        "left" => Some(0xFF51),
        "up" => Some(0xFF52),
        "right" => Some(0xFF53),
        "down" => Some(0xFF54),
        "home" => Some(0xFF50),
        "end" => Some(0xFF57),
        "pageup" => Some(0xFF55),
        "pagedown" => Some(0xFF56),
        "space" => Some(0x20),
        _ => None,
    };
    if named.is_some() {
        return named;
    }
    if let Some(rest) = lower.strip_prefix('f') {
        if let Ok(n) = rest.parse::<u32>() {
            if (1..=12).contains(&n) {
                return Some(0xFFBE + (n - 1));
            }
        }
    }
    let mut chars = name.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii() => Some(c as u32),
        _ => None,
    }
}

/// Characters typed with Shift held (from the Python reference).
fn is_shifted(ch: char) -> bool {
    matches!(
        ch,
        'A'..='Z'
            | '~'
            | '!'
            | '@'
            | '#'
            | '$'
            | '%'
            | '^'
            | '&'
            | '*'
            | '('
            | ')'
            | '_'
            | '+'
            | '{'
            | '}'
            | '|'
            | ':'
            | '"'
            | '<'
            | '>'
            | '?'
    )
}

// ---------------------------------------------------------------------------
// Client message encoders (RFB wire formats).
// ---------------------------------------------------------------------------

fn encode_pointer_event(x: u16, y: u16, buttons: u8) -> [u8; 6] {
    let mut out = [0u8; 6];
    out[0] = 5;
    out[1] = buttons;
    out[2..4].copy_from_slice(&x.to_be_bytes());
    out[4..6].copy_from_slice(&y.to_be_bytes());
    out
}

fn encode_key_event(down: bool, key: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = 4;
    out[1] = u8::from(down);
    out[4..8].copy_from_slice(&key.to_be_bytes());
    out
}

fn encode_framebuffer_update_request(
    incremental: bool,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[0] = 3;
    out[1] = u8::from(incremental);
    out[2..4].copy_from_slice(&x.to_be_bytes());
    out[4..6].copy_from_slice(&y.to_be_bytes());
    out[6..8].copy_from_slice(&w.to_be_bytes());
    out[8..10].copy_from_slice(&h.to_be_bytes());
    out
}

/// SetPixelFormat: 32 bpp, depth 24, little-endian, true-colour,
/// max 255/255/255, shifts R16 G8 B0 → pixels arrive as B,G,R,X.
fn encode_set_pixel_format() -> [u8; 20] {
    let mut out = [0u8; 20];
    out[4] = 32; // bits-per-pixel
    out[5] = 24; // depth
    out[6] = 0; // big-endian = false
    out[7] = 1; // true-colour
    out[8..10].copy_from_slice(&255u16.to_be_bytes());
    out[10..12].copy_from_slice(&255u16.to_be_bytes());
    out[12..14].copy_from_slice(&255u16.to_be_bytes());
    out[14] = 16; // red-shift
    out[15] = 8; // green-shift
    out[16] = 0; // blue-shift
    out
}

fn encode_set_encodings() -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = 2;
    out[2..4].copy_from_slice(&1u16.to_be_bytes());
    // encoding 0 (Raw) follows at out[4..8], already zero.
    out
}

// ---------------------------------------------------------------------------
// ARD (security type 30) helpers.
// ---------------------------------------------------------------------------

fn bigint_to_be_padded(v: &BigUint, len: usize) -> Vec<u8> {
    let bytes = v.to_bytes_be();
    if bytes.len() >= len {
        bytes
    } else {
        let mut out = vec![0u8; len - bytes.len()];
        out.extend_from_slice(&bytes);
        out
    }
}

fn md5_key(shared: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(shared);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest);
    key
}

fn aes128_ecb_encrypt(key: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let key = aes::cipher::generic_array::GenericArray::from_slice(key);
    let cipher = Aes128::new(key);
    let mut out = data.to_vec();
    for chunk in out.as_chunks_mut::<16>().0 {
        let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(chunk);
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
    }
    out
}

#[cfg(test)]
fn aes128_ecb_decrypt(key: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new_from_slice(key).expect("16-byte AES key");
    let mut out = data.to_vec();
    for chunk in out.as_chunks_mut::<16>().0 {
        let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        chunk.copy_from_slice(&block);
    }
    out
}

/// 128-byte credential block: random filler, NUL-terminated username at
/// [0..64), NUL-terminated password at [64..128).
fn build_credential_block(
    user: &str,
    password: &str,
    filler: [u8; 128],
) -> Result<[u8; 128], Error> {
    if user.len() >= 64 {
        return Err(Error::Protocol(
            "username too long for ARD auth".to_string(),
        ));
    }
    if password.len() >= 64 {
        return Err(Error::Protocol(
            "password too long for ARD auth".to_string(),
        ));
    }
    let mut block = filler;
    block[..user.len()].copy_from_slice(user.as_bytes());
    block[user.len()] = 0;
    block[64..64 + password.len()].copy_from_slice(password.as_bytes());
    block[64 + password.len()] = 0;
    Ok(block)
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8], stage: &'static str) -> Result<(), Error> {
    stream.read_exact(buf).map_err(|e| match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Error::Timeout(stage),
        _ => Error::Io(e),
    })
}

fn write_all(stream: &mut TcpStream, buf: &[u8], stage: &'static str) -> Result<(), Error> {
    stream.write_all(buf).map_err(|e| match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Error::Timeout(stage),
        _ => Error::Io(e),
    })
}

fn ard_auth(stream: &mut TcpStream, creds: &Credentials) -> Result<(), Error> {
    let mut head = [0u8; 4];
    read_exact(stream, &mut head, "auth")?;
    let gen = BigUint::from(u32::from(u16::from_be_bytes([head[0], head[1]])));
    let keylen = usize::from(u16::from_be_bytes([head[2], head[3]]));
    if keylen == 0 || keylen > 2048 {
        return Err(Error::Protocol(format!(
            "implausible ARD key length {keylen}"
        )));
    }
    let mut prime_bytes = vec![0u8; keylen];
    read_exact(stream, &mut prime_bytes, "auth")?;
    let mut server_pub_bytes = vec![0u8; keylen];
    read_exact(stream, &mut server_pub_bytes, "auth")?;
    let prime = BigUint::from_bytes_be(&prime_bytes);
    if prime <= BigUint::from(2u32) {
        return Err(Error::Protocol("invalid ARD prime".to_string()));
    }
    let server_pub = BigUint::from_bytes_be(&server_pub_bytes);

    // Random private key in [1, prime-2], as in the Python reference.
    let mut priv_bytes = vec![0u8; keylen];
    OsRng.fill_bytes(&mut priv_bytes);
    let modulus = &prime - BigUint::from(2u32);
    let priv_key = (BigUint::from_bytes_be(&priv_bytes) % &modulus) + BigUint::one();
    let client_pub = gen.modpow(&priv_key, &prime);
    let shared = server_pub.modpow(&priv_key, &prime);
    let shared_bytes = bigint_to_be_padded(&shared, keylen);
    let key = md5_key(&shared_bytes);

    let mut filler = [0u8; 128];
    OsRng.fill_bytes(&mut filler);
    let block = build_credential_block(&creds.user, &creds.password, filler)?;
    let ciphertext = aes128_ecb_encrypt(&key, &block);
    let client_pub_bytes = bigint_to_be_padded(&client_pub, keylen);
    write_all(stream, &ciphertext, "auth")?;
    write_all(stream, &client_pub_bytes, "auth")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared framebuffer state between the reader thread and Viewer methods.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Watcher {
    /// Sequence number of the last update that had begun when this watcher
    /// registered. Only updates with seq > begun_seq count for it.
    begun_seq: u64,
    pixels: u64,
    saw_completion: bool,
}

struct Inner {
    fb: Vec<u8>,
    alive: bool,
    failure: Option<String>,
    failure_protocol: bool,
    begun_seq: u64,
    watchers: HashMap<u64, Watcher>,
    next_watcher: u64,
}

struct Shared {
    width: u32,
    height: u32,
    inner: Mutex<Inner>,
    cond: Condvar,
}

impl Shared {
    fn is_alive(&self) -> bool {
        self.inner.lock().map(|g| g.alive).unwrap_or(false)
    }

    fn set_dead(&self, protocol: bool, message: String) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.alive = false;
            inner.failure_protocol = protocol;
            inner.failure = Some(message);
        }
        self.cond.notify_all();
    }

    fn register_watcher(&self) -> u64 {
        let mut inner = lock(&self.inner);
        let id = inner.next_watcher;
        inner.next_watcher += 1;
        let begun_seq = inner.begun_seq;
        inner.watchers.insert(
            id,
            Watcher {
                begun_seq,
                pixels: 0,
                saw_completion: false,
            },
        );
        id
    }

    fn remove_watcher(&self, id: u64) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.watchers.remove(&id);
        }
    }
}

/// Read `buf` fully; on error mark the connection dead and return false.
fn read_or_die(stream: &mut TcpStream, buf: &mut [u8], shared: &Shared) -> bool {
    match stream.read_exact(buf) {
        Ok(()) => true,
        Err(e) => {
            shared.set_dead(false, format!("reader: {e}"));
            false
        }
    }
}

fn reader_loop(mut stream: TcpStream, shared: Arc<Shared>) {
    loop {
        let mut ty = [0u8; 1];
        if !read_or_die(&mut stream, &mut ty, &shared) {
            return;
        }
        match ty[0] {
            0 => {
                // FramebufferUpdate: pad, nrects.
                let mut hdr = [0u8; 3];
                if !read_or_die(&mut stream, &mut hdr, &shared) {
                    return;
                }
                let nrects = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
                let seq = {
                    let mut inner = match shared.inner.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    inner.begun_seq += 1;
                    inner.begun_seq
                };
                for _ in 0..nrects {
                    let mut rhdr = [0u8; 12];
                    if !read_or_die(&mut stream, &mut rhdr, &shared) {
                        return;
                    }
                    let x = u32::from(u16::from_be_bytes([rhdr[0], rhdr[1]]));
                    let y = u32::from(u16::from_be_bytes([rhdr[2], rhdr[3]]));
                    let rw = u32::from(u16::from_be_bytes([rhdr[4], rhdr[5]]));
                    let rh = u32::from(u16::from_be_bytes([rhdr[6], rhdr[7]]));
                    let enc = i32::from_be_bytes([rhdr[8], rhdr[9], rhdr[10], rhdr[11]]);
                    if enc != 0 {
                        shared.set_dead(
                            true,
                            format!("non-raw encoding {enc} in framebuffer update"),
                        );
                        return;
                    }
                    let nbytes = (rw as usize)
                        .checked_mul(rh as usize)
                        .and_then(|n| n.checked_mul(4));
                    let nbytes = match nbytes {
                        Some(n) if n <= (1 << 28) => n,
                        _ => {
                            shared.set_dead(true, "implausible rect size".to_string());
                            return;
                        }
                    };
                    let mut pixels = vec![0u8; nbytes];
                    if !read_or_die(&mut stream, &mut pixels, &shared) {
                        return;
                    }
                    {
                        let mut inner = match shared.inner.lock() {
                            Ok(g) => g,
                            Err(_) => return,
                        };
                        let fw = shared.width as usize;
                        let fh = shared.height as usize;
                        for row in 0..rh as usize {
                            let dst_y = y as usize + row;
                            if dst_y >= fh {
                                break;
                            }
                            let src_row = row * (rw as usize) * 4;
                            for col in 0..rw as usize {
                                let dst_x = x as usize + col;
                                if dst_x >= fw {
                                    break;
                                }
                                let s = src_row + col * 4;
                                let d = (dst_y * fw + dst_x) * 3;
                                // Wire order is B, G, R, X.
                                inner.fb[d] = pixels[s + 2];
                                inner.fb[d + 1] = pixels[s + 1];
                                inner.fb[d + 2] = pixels[s];
                            }
                        }
                        let npix = (rw as u64) * (rh as u64);
                        for w in inner.watchers.values_mut() {
                            if seq > w.begun_seq {
                                w.pixels += npix;
                            }
                        }
                    }
                }
                {
                    let mut inner = match shared.inner.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    for w in inner.watchers.values_mut() {
                        if seq > w.begun_seq {
                            w.saw_completion = true;
                        }
                    }
                }
                shared.cond.notify_all();
            }
            1 => {
                // SetColourMapEntries: pad, first u16, count u16, count*(r,g,b)u16.
                let mut hdr = [0u8; 5];
                if !read_or_die(&mut stream, &mut hdr, &shared) {
                    return;
                }
                let count = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut entries = vec![0u8; count * 6];
                if !read_or_die(&mut stream, &mut entries, &shared) {
                    return;
                }
            }
            2 => {
                // Bell: no payload.
            }
            3 => {
                // ServerCutText: 3 pad bytes, u32 length, text.
                let mut hdr = [0u8; 7];
                if !read_or_die(&mut stream, &mut hdr, &shared) {
                    return;
                }
                let len = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
                if len > (1 << 24) {
                    shared.set_dead(true, "implausible cut text length".to_string());
                    return;
                }
                let mut text = vec![0u8; len];
                if !read_or_die(&mut stream, &mut text, &shared) {
                    return;
                }
            }
            other => {
                shared.set_dead(true, format!("unexpected server message {other}"));
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Viewer.
// ---------------------------------------------------------------------------

/// A connected RFB viewer. Writes are serialised through a mutex; a reader
/// thread owns the read side and keeps the shared framebuffer current.
pub struct Viewer {
    writer: Arc<Mutex<TcpStream>>,
    shared: Arc<Shared>,
    width: u32,
    height: u32,
    desktop_name: String,
    reader: Option<thread::JoinHandle<()>>,
}

fn validate_credentials(creds: &Credentials) -> Result<(), Error> {
    if creds.user.len() >= 64 {
        return Err(Error::Protocol(
            "username too long for ARD auth".to_string(),
        ));
    }
    if creds.password.len() >= 64 {
        return Err(Error::Protocol(
            "password too long for ARD auth".to_string(),
        ));
    }
    Ok(())
}

fn effective_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        Duration::from_millis(1)
    } else {
        timeout
    }
}

impl Viewer {
    pub fn connect(
        host: &str,
        port: u16,
        creds: &Credentials,
        timeout: Duration,
    ) -> Result<Viewer, Error> {
        validate_credentials(creds)?;
        let effective = effective_timeout(timeout);
        let addrs: Vec<_> = (host, port).to_socket_addrs().map_err(Error::Io)?.collect();
        if addrs.is_empty() {
            return Err(Error::Protocol(format!("cannot resolve {host}:{port}")));
        }
        let mut stream = None;
        let mut last_err: Option<std::io::Error> = None;
        for addr in &addrs {
            match TcpStream::connect_timeout(addr, effective) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let stream = match stream {
            Some(s) => s,
            None => {
                return Err(match last_err {
                    Some(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) =>
                    {
                        Error::Timeout("connect")
                    }
                    Some(e) => Error::Io(e),
                    None => Error::Protocol("no address to connect to".to_string()),
                })
            }
        };
        Self::handshake(stream, creds, effective)
    }

    /// Complete the RFB/ARD handshake over an already-connected TCP stream. Callers that
    /// validate/parse the endpoint themselves can connect with `TcpStream::connect_timeout`
    /// and pass the exact connected stream here without any re-resolution.
    pub fn from_tcp_stream(
        stream: TcpStream,
        creds: &Credentials,
        timeout: Duration,
    ) -> Result<Viewer, Error> {
        validate_credentials(creds)?;
        Self::handshake(stream, creds, effective_timeout(timeout))
    }

    fn handshake(
        mut stream: TcpStream,
        creds: &Credentials,
        effective: Duration,
    ) -> Result<Viewer, Error> {
        set_stream_timeouts(&stream, Some(effective))?;

        // ProtocolVersion: read the server's, announce ours (003.889).
        let mut version = [0u8; 12];
        read_exact(&mut stream, &mut version, "version")?;
        if !version.starts_with(b"RFB ") {
            return Err(Error::Protocol(format!(
                "unexpected server version {:?}",
                String::from_utf8_lossy(&version)
            )));
        }
        write_all(&mut stream, CLIENT_VERSION, "version")?;

        // Security types.
        let mut nbuf = [0u8; 1];
        read_exact(&mut stream, &mut nbuf, "security")?;
        if nbuf[0] == 0 {
            let mut lbuf = [0u8; 4];
            read_exact(&mut stream, &mut lbuf, "security")?;
            let rlen = u32::from_be_bytes(lbuf) as usize;
            if rlen > (1 << 20) {
                return Err(Error::Refused("server refused connection".to_string()));
            }
            let mut reason = vec![0u8; rlen];
            read_exact(&mut stream, &mut reason, "security")?;
            return Err(Error::Refused(
                String::from_utf8_lossy(&reason).into_owned(),
            ));
        }
        let mut types = vec![0u8; usize::from(nbuf[0])];
        read_exact(&mut stream, &mut types, "security")?;
        if !types.contains(&30) {
            return Err(Error::Protocol(format!(
                "ARD security type 30 not offered (server offers {types:?})"
            )));
        }
        write_all(&mut stream, &[30], "security")?;

        ard_auth(&mut stream, creds)?;

        let mut rbuf = [0u8; 4];
        read_exact(&mut stream, &mut rbuf, "auth")?;
        let result = u32::from_be_bytes(rbuf);
        if result != 0 {
            // Optional reason: u32 length + text. Length is only read when
            // the server actually sends it; EOF/error yields an empty reason.
            let reason = read_optional_reason(&mut stream);
            return Err(Error::AuthFailed(if reason.is_empty() {
                format!("security result {result}")
            } else {
                format!("security result {result}: {reason}")
            }));
        }

        // ClientInit: shared = 1.
        write_all(&mut stream, &[1], "client-init")?;

        // ServerInit.
        let mut sinit = [0u8; 24];
        read_exact(&mut stream, &mut sinit, "server-init")?;
        let width = u32::from(u16::from_be_bytes([sinit[0], sinit[1]]));
        let height = u32::from(u16::from_be_bytes([sinit[2], sinit[3]]));
        let name_len = u32::from_be_bytes([sinit[20], sinit[21], sinit[22], sinit[23]]) as usize;
        if width == 0 || height == 0 {
            return Err(Error::Protocol(format!(
                "server reported implausible size {width}x{height}"
            )));
        }
        if name_len > (1 << 20) {
            return Err(Error::Protocol(
                "implausible desktop name length".to_string(),
            ));
        }
        let mut name_bytes = vec![0u8; name_len];
        read_exact(&mut stream, &mut name_bytes, "server-init")?;
        let desktop_name = String::from_utf8_lossy(&name_bytes).into_owned();

        // Fixed little-endian BGRX pixel format, then Raw encoding only.
        write_all(&mut stream, &encode_set_pixel_format(), "set-pixel-format")?;
        write_all(&mut stream, &encode_set_encodings(), "set-encodings")?;

        set_stream_timeouts(&stream, None)?;

        let shared = Arc::new(Shared {
            width,
            height,
            inner: Mutex::new(Inner {
                fb: vec![0u8; (width * height * 3) as usize],
                alive: true,
                failure: None,
                failure_protocol: false,
                begun_seq: 0,
                watchers: HashMap::new(),
                next_watcher: 0,
            }),
            cond: Condvar::new(),
        });

        let reader_stream = stream.try_clone().map_err(Error::Io)?;
        let reader_shared = Arc::clone(&shared);
        let reader = thread::spawn(move || reader_loop(reader_stream, reader_shared));

        Ok(Viewer {
            writer: Arc::new(Mutex::new(stream)),
            shared,
            width,
            height,
            desktop_name,
            reader: Some(reader),
        })
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn desktop_name(&self) -> String {
        self.desktop_name.clone()
    }

    /// Non-incremental full update; waits until the whole frame has arrived
    /// (possibly split across several FramebufferUpdate messages).
    pub fn capture(&self, timeout: Duration) -> Result<Frame, Error> {
        let watcher_id = self.shared.register_watcher();
        let req = encode_framebuffer_update_request(
            false,
            0,
            0,
            self.width.min(u16::MAX as u32) as u16,
            self.height.min(u16::MAX as u32) as u16,
        );
        if let Err(e) = self.write_bytes(&req) {
            self.shared.remove_watcher(watcher_id);
            return Err(e);
        }
        let total = u64::from(self.width) * u64::from(self.height);
        let deadline = Instant::now() + timeout;
        loop {
            let mut inner = lock(&self.shared.inner);
            if let Some(w) = inner.watchers.get(&watcher_id).cloned() {
                if w.saw_completion && w.pixels >= total {
                    let rgb = inner.fb.clone();
                    inner.watchers.remove(&watcher_id);
                    drop(inner);
                    return Ok(Frame {
                        width: self.width,
                        height: self.height,
                        rgb,
                    });
                }
            }
            if !inner.alive {
                let protocol = inner.failure_protocol;
                let message = inner.failure.clone();
                inner.watchers.remove(&watcher_id);
                drop(inner);
                return Err(if protocol {
                    Error::Protocol(message.unwrap_or_else(|| "reader failed".to_string()))
                } else {
                    Error::Closed
                });
            }
            let now = Instant::now();
            if now >= deadline {
                inner.watchers.remove(&watcher_id);
                return Err(Error::Timeout("capture"));
            }
            let remaining = deadline - now;
            let (guard, _) = match self.shared.cond.wait_timeout(inner, remaining) {
                Ok(result) => result,
                Err(poisoned) => poisoned.into_inner(),
            };
            inner = guard;
        }
    }

    /// Incremental update request for the full screen (live-viewer keepalive).
    pub fn keepalive(&self) -> Result<(), Error> {
        let req = encode_framebuffer_update_request(
            true,
            0,
            0,
            self.width.min(u16::MAX as u32) as u16,
            self.height.min(u16::MAX as u32) as u16,
        );
        self.write_bytes(&req)
    }

    pub fn pointer(&self, x: u16, y: u16, buttons: u8) -> Result<(), Error> {
        self.write_bytes(&encode_pointer_event(x, y, buttons))
    }

    pub fn move_to(&self, x: u16, y: u16) -> Result<(), Error> {
        self.pointer(x, y, 0)
    }

    /// Move, wait 150 ms, button 1 down, wait 80 ms, button up.
    #[expect(
        clippy::disallowed_methods,
        reason = "RFB input gesture pacing requires inter-event timing"
    )]
    pub fn click(&self, x: u16, y: u16) -> Result<(), Error> {
        self.pointer(x, y, 0)?;
        thread::sleep(Duration::from_millis(150));
        self.pointer(x, y, 1)?;
        thread::sleep(Duration::from_millis(80));
        self.pointer(x, y, 0)
    }

    /// Button 1 down at (x1,y1), `steps` interpolated moves with button 1
    /// held (~16 ms apart), then button up at (x2,y2).
    #[expect(
        clippy::disallowed_methods,
        reason = "RFB input gesture pacing requires inter-event timing"
    )]
    pub fn drag(&self, x1: u16, y1: u16, x2: u16, y2: u16, steps: u32) -> Result<(), Error> {
        let steps = steps.max(1);
        self.pointer(x1, y1, 1)?;
        for i in 1..=steps {
            let x = interpolate(x1, x2, i, steps);
            let y = interpolate(y1, y2, i, steps);
            self.pointer(x, y, 1)?;
            thread::sleep(Duration::from_millis(16));
        }
        self.pointer(x2, y2, 0)
    }

    /// Press and release a keysym with 30 ms gaps.
    #[expect(
        clippy::disallowed_methods,
        reason = "RFB input gesture pacing requires inter-event timing"
    )]
    pub fn key(&self, keysym: u32) -> Result<(), Error> {
        self.send_key(true, keysym)?;
        thread::sleep(Duration::from_millis(30));
        self.send_key(false, keysym)?;
        thread::sleep(Duration::from_millis(30));
        Ok(())
    }

    /// Type ASCII text; shifted characters are wrapped in Shift_L down/up.
    #[expect(
        clippy::disallowed_methods,
        reason = "RFB input gesture pacing requires inter-event timing"
    )]
    pub fn type_text(&self, text: &str) -> Result<(), Error> {
        if !text.is_ascii() {
            return Err(Error::Protocol("type_text expects ASCII text".to_string()));
        }
        for ch in text.chars() {
            if is_shifted(ch) {
                self.send_key(true, KEYSYM_SHIFT_L)?;
                thread::sleep(Duration::from_millis(20));
                self.key(ch as u32)?;
                self.send_key(false, KEYSYM_SHIFT_L)?;
                thread::sleep(Duration::from_millis(20));
            } else {
                self.key(ch as u32)?;
            }
        }
        Ok(())
    }

    /// E.g. "Command+space", "Command+Shift+4", "Control+a": hold the
    /// modifiers (in order), tap the last key, release modifiers reversed.
    #[expect(
        clippy::disallowed_methods,
        reason = "RFB input gesture pacing requires inter-event timing"
    )]
    pub fn combo(&self, spec: &str) -> Result<(), Error> {
        let parts: Vec<&str> = spec.split('+').map(str::trim).collect();
        if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
            return Err(Error::Protocol(format!("invalid combo {spec:?}")));
        }
        let (mod_parts, last) = parts.split_at(parts.len() - 1);
        let mut mods = Vec::with_capacity(mod_parts.len());
        for m in mod_parts {
            match keysym(m) {
                Some(sym) => mods.push(sym),
                None => return Err(Error::Protocol(format!("unknown modifier {m:?} in combo"))),
            }
        }
        let last_sym = match keysym(last[0]) {
            Some(sym) => sym,
            None => {
                return Err(Error::Protocol(format!(
                    "unknown key {:?} in combo",
                    last[0]
                )))
            }
        };
        for m in &mods {
            self.send_key(true, *m)?;
            thread::sleep(Duration::from_millis(30));
        }
        self.key(last_sym)?;
        for m in mods.iter().rev() {
            self.send_key(false, *m)?;
            thread::sleep(Duration::from_millis(30));
        }
        Ok(())
    }

    /// False once the reader thread has hit EOF or a protocol error.
    pub fn is_alive(&self) -> bool {
        self.shared.is_alive()
    }

    pub fn close(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if let Ok(mut inner) = self.shared.inner.lock() {
            inner.alive = false;
        }
        self.shared.cond.notify_all();
        if let Ok(stream) = self.writer.lock() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "close is infallible and the socket is being torn down; a shutdown error cannot change the outcome"
            )]
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(handle) = self.reader.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "close is infallible; a panicked reader thread is already recorded as a failure on the shared state"
            )]
            let _ = handle.join();
        }
    }

    fn write_bytes(&self, bytes: &[u8]) -> Result<(), Error> {
        if !self.shared.is_alive() {
            return Err(Error::Closed);
        }
        let mut stream = lock(&self.writer);
        match stream.write_all(bytes) {
            Ok(()) => Ok(()),
            Err(e) => {
                if self.shared.is_alive() {
                    Err(Error::Io(e))
                } else {
                    Err(Error::Closed)
                }
            }
        }
    }

    /// One key transition (press or release), for callers that time their own down/up.
    pub fn key_event(&self, down: bool, keysym: u32) -> Result<(), Error> {
        self.send_key(down, keysym)
    }

    fn send_key(&self, down: bool, keysym: u32) -> Result<(), Error> {
        self.write_bytes(&encode_key_event(down, keysym))
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn interpolate(from: u16, to: u16, i: u32, steps: u32) -> u16 {
    let v = i64::from(from) + (i64::from(to) - i64::from(from)) * i64::from(i) / i64::from(steps);
    v.clamp(0, i64::from(u16::MAX)) as u16
}

/// Best-effort read of the optional failure reason after a non-zero
/// SecurityResult. Any error (EOF, timeout, implausible length) yields "".
fn read_optional_reason(stream: &mut TcpStream) -> String {
    let mut lbuf = [0u8; 4];
    if stream.read_exact(&mut lbuf).is_err() {
        return String::new();
    }
    let len = u32::from_be_bytes(lbuf) as usize;
    if len > (1 << 20) {
        return String::new();
    }
    let mut buf = vec![0u8; len];
    if stream.read_exact(&mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keysym_mapping() {
        assert_eq!(keysym("Command"), Some(0xFFEB));
        assert_eq!(keysym("command"), Some(0xFFEB));
        assert_eq!(keysym("Super_L"), Some(0xFFEB));
        assert_eq!(keysym("Option"), Some(0xFFE9));
        assert_eq!(keysym("Alt_L"), Some(0xFFE9));
        assert_eq!(keysym("Control"), Some(0xFFE3));
        assert_eq!(keysym("Control_L"), Some(0xFFE3));
        assert_eq!(keysym("Shift"), Some(0xFFE1));
        assert_eq!(keysym("Return"), Some(0xFF0D));
        assert_eq!(keysym("Tab"), Some(0xFF09));
        assert_eq!(keysym("Escape"), Some(0xFF1B));
        assert_eq!(keysym("BackSpace"), Some(0xFF08));
        assert_eq!(keysym("Delete"), Some(0xFFFF));
        assert_eq!(keysym("Left"), Some(0xFF51));
        assert_eq!(keysym("Up"), Some(0xFF52));
        assert_eq!(keysym("Right"), Some(0xFF53));
        assert_eq!(keysym("Down"), Some(0xFF54));
        assert_eq!(keysym("Home"), Some(0xFF50));
        assert_eq!(keysym("End"), Some(0xFF57));
        assert_eq!(keysym("PageUp"), Some(0xFF55));
        assert_eq!(keysym("PageDown"), Some(0xFF56));
        assert_eq!(keysym("Space"), Some(0x20));
        assert_eq!(keysym("space"), Some(0x20));
        assert_eq!(keysym("F1"), Some(0xFFBE));
        assert_eq!(keysym("F12"), Some(0xFFC9));
        assert_eq!(keysym("f5"), Some(0xFFC2));
        // Single ASCII characters map to their code point.
        assert_eq!(keysym("a"), Some(0x61));
        assert_eq!(keysym("A"), Some(0x41));
        assert_eq!(keysym("4"), Some(0x34));
        assert_eq!(keysym(" "), Some(0x20));
        assert_eq!(keysym("+"), Some(0x2B));
        // Unknown / non-ASCII.
        assert_eq!(keysym("BogusKey"), None);
        assert_eq!(keysym(""), None);
        assert_eq!(keysym("F13"), None);
        assert_eq!(keysym("é"), None);
        assert_eq!(keysym("ab"), None);
    }

    #[test]
    fn shifted_detection() {
        for c in "AZaz!@#$%^&*()_+{}|:\"<>?~".chars() {
            let expect = !c.is_ascii_lowercase() && !c.is_ascii_digit();
            assert_eq!(is_shifted(c), expect, "char {c:?}");
        }
        assert!(is_shifted('A'));
        assert!(is_shifted('_'));
        assert!(!is_shifted('a'));
        assert!(!is_shifted('5'));
        assert!(!is_shifted(' '));
        assert!(!is_shifted('-'));
        assert!(!is_shifted('='));
        assert!(!is_shifted(';'));
        assert!(!is_shifted('\''));
        assert!(!is_shifted('/'));
        assert!(!is_shifted(','));
        assert!(!is_shifted('.'));
    }

    #[test]
    fn message_encodings_match_rfb() {
        assert_eq!(
            encode_pointer_event(0x0102, 0x0304, 0b101),
            [5, 0b101, 0x01, 0x02, 0x03, 0x04]
        );
        assert_eq!(
            encode_key_event(true, 0xFFEB),
            [4, 1, 0, 0, 0x00, 0x00, 0xFF, 0xEB]
        );
        assert_eq!(encode_key_event(false, 0x61), [4, 0, 0, 0, 0, 0, 0, 0x61]);
        assert_eq!(
            encode_framebuffer_update_request(false, 0, 0, 1800, 1169),
            [3, 0, 0, 0, 0, 0, 0x07, 0x08, 0x04, 0x91]
        );
        assert_eq!(
            encode_framebuffer_update_request(true, 1, 2, 3, 4),
            [3, 1, 0, 1, 0, 2, 0, 3, 0, 4]
        );
        assert_eq!(
            encode_set_pixel_format(),
            [
                0, 0, 0, 0, // type + pad
                32, 24, 0, 1, // bpp, depth, big-endian, true-colour
                0, 255, 0, 255, 0, 255, // maxima
                16, 8, 0, // shifts
                0, 0, 0, // padding
            ]
        );
        assert_eq!(encode_set_encodings(), [2, 0, 0, 1, 0, 0, 0, 0]);
    }

    #[test]
    fn credential_block_layout_and_aes_round_trip() {
        let filler = [0xAAu8; 128];
        let block = build_credential_block("alice", "s3cret", filler).unwrap();
        assert_eq!(&block[0..6], b"alice\0");
        assert!(block[6..64].iter().all(|&b| b == 0xAA));
        assert_eq!(&block[64..71], b"s3cret\0");
        assert!(block[71..128].iter().all(|&b| b == 0xAA));

        let key = *b"0123456789abcdef";
        let ciphertext = aes128_ecb_encrypt(&key, &block);
        assert_ne!(ciphertext, block.to_vec());
        assert_eq!(ciphertext.len(), 128);
        let recovered = aes128_ecb_decrypt(&key, &ciphertext);
        assert_eq!(recovered, block.to_vec());
        // Offsets survive the round trip.
        assert_eq!(&recovered[0..6], b"alice\0");
        assert_eq!(&recovered[64..71], b"s3cret\0");

        // Too-long credentials are refused (need room for the NUL).
        assert!(build_credential_block(&"u".repeat(64), "p", filler).is_err());
        assert!(build_credential_block("u", &"p".repeat(64), filler).is_err());
        assert!(build_credential_block(&"u".repeat(63), &"p".repeat(63), filler).is_ok());
    }

    #[test]
    fn dh_shared_secret_and_padding_agree() {
        // Small DH exchange: both sides derive identical padded shared
        // secrets and therefore identical MD5 AES keys.
        let prime = BigUint::from(23u32);
        let gen = BigUint::from(5u32);
        let priv_a = BigUint::from(6u32);
        let priv_b = BigUint::from(15u32);
        let pub_a = gen.modpow(&priv_a, &prime);
        let pub_b = gen.modpow(&priv_b, &prime);
        let shared_a = pub_b.modpow(&priv_a, &prime);
        let shared_b = pub_a.modpow(&priv_b, &prime);
        assert_eq!(shared_a, shared_b);
        assert_eq!(
            bigint_to_be_padded(&shared_a, 4),
            bigint_to_be_padded(&shared_b, 4)
        );
        assert_eq!(
            md5_key(&bigint_to_be_padded(&shared_a, 4)),
            md5_key(&bigint_to_be_padded(&shared_b, 4))
        );
        // Leading-zero padding.
        assert_eq!(
            bigint_to_be_padded(&BigUint::from(0xFFu32), 4),
            vec![0, 0, 0, 0xFF]
        );
    }

    #[test]
    fn credentials_debug_redacts_password() {
        let creds = Credentials {
            user: "alice".to_string(),
            password: "hunter2-secret".to_string(),
        };
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("alice"), "{dbg}");
        assert!(!dbg.contains("hunter2-secret"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
    }

    #[test]
    fn frame_helpers() {
        let mut rgb = vec![0u8; 4 * 2 * 3];
        // Pixel (1,0) lit red-ish; (3,1) has blue 9 (>8).
        rgb[3] = 200;
        rgb[23] = 9;
        let frame = Frame {
            width: 4,
            height: 2,
            rgb: rgb.clone(),
        };
        assert_eq!(frame.pixel(1, 0), [200, 0, 0]);
        assert_eq!(frame.pixel(3, 1), [0, 0, 9]);
        assert_eq!(frame.pixel(0, 0), [0, 0, 0]);
        assert_eq!(frame.pixel(4, 0), [0, 0, 0]);
        assert_eq!(frame.pixel(0, 99), [0, 0, 0]);
        assert_eq!(frame.nonblack_fraction(), 0.25);

        let png = frame.to_png(1);
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let png2 = frame.to_png(2);
        assert_eq!(&png2[..8], b"\x89PNG\r\n\x1a\n");
        // scale 0 behaves as 1.
        assert_eq!(frame.to_png(0), png);
    }

    #[test]
    fn interpolate_endpoints_and_midpoint() {
        assert_eq!(interpolate(10, 20, 0, 4), 10);
        assert_eq!(interpolate(10, 20, 2, 4), 15);
        assert_eq!(interpolate(10, 20, 4, 4), 20);
        assert_eq!(interpolate(20, 10, 4, 4), 10);
    }

    #[test]
    fn stream_timeout_errors_are_propagated() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (_server, _) = listener.accept().expect("accept");
        let error = set_stream_timeouts(&client, Some(Duration::ZERO))
            .expect_err("zero timeout is rejected by the OS");
        assert!(matches!(error, Error::Io(_)), "{error:?}");
    }
}
