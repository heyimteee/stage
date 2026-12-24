//! Integration test against an in-process fake RFB server on 127.0.0.1.
//! The server speaks RFB 003.889, offers security types [30, 33], runs the
//! ARD Diffie-Hellman exchange (using the prime 2^255-19 as a small safe
//! test modulus), decrypts the credentials and asserts their layout, then
//! answers framebuffer requests with Raw rects split across two messages.

#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "integration test fake RFB server unwraps fixture sockets, codecs and assertions"
    )
)]

use aes::cipher::{BlockDecrypt, KeyInit};
use aes::Aes128;
use md5::{Digest, Md5};
use num_bigint::BigUint;
use num_traits::One;
use stage_rfb::{Credentials, Error, Viewer};
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const W: u16 = 64;
const H: u16 = 48;
const DESKTOP: &str = "stage-fake";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ev {
    SetPixelFormat(Vec<u8>),
    SetEncodings(Vec<u8>),
    UpdateRequest {
        incremental: bool,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
    },
    Pointer {
        x: u16,
        y: u16,
        buttons: u8,
    },
    Key {
        down: bool,
        keysym: u32,
    },
}

#[derive(Default)]
struct ServerState {
    version: Mutex<Option<Vec<u8>>>,
    security_choice: Mutex<Option<u8>>,
    client_init: Mutex<Option<u8>>,
    creds: Mutex<Option<(String, String)>>,
    events: Mutex<Vec<Ev>>,
    events_cv: Condvar,
}

impl ServerState {
    fn push_event(&self, event: Ev) {
        self.events.lock().unwrap().push(event);
        self.events_cv.notify_all();
    }
}

struct ServerOptions {
    user: String,
    password: String,
    close_after_settings: bool,
}

struct FakeServer {
    port: u16,
    state: Arc<ServerState>,
    handle: Option<thread::JoinHandle<()>>,
}

fn pattern_rgb(x: u32, y: u32) -> [u8; 3] {
    [
        ((x * 3 + y * 5) % 256) as u8,
        ((x * 7 + y * 11) % 256) as u8,
        ((x * 13 + y * 17) % 256) as u8,
    ]
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn test_prime_bytes() -> Vec<u8> {
    // 2^255-19 (the Curve25519 prime), 32 bytes.
    hex_bytes("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
}

fn padded(v: &BigUint, len: usize) -> Vec<u8> {
    let b = v.to_bytes_be();
    if b.len() >= len {
        b
    } else {
        let mut out = vec![0u8; len - b.len()];
        out.extend_from_slice(&b);
        out
    }
}

fn md5_key(shared: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(shared);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest);
    key
}

fn aes_decrypt(key: &[u8; 16], data: &mut [u8]) {
    let cipher = Aes128::new_from_slice(key).unwrap();
    for chunk in data.as_chunks_mut::<16>().0 {
        let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        chunk.copy_from_slice(&block);
    }
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> bool {
    stream.read_exact(buf).is_ok()
}

fn upto_nul(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn send_update(stream: &mut TcpStream, rects: &[(u16, u16, u16, u16)]) -> bool {
    let mut out = Vec::new();
    out.push(0u8); // FramebufferUpdate
    out.push(0);
    out.extend_from_slice(&(rects.len() as u16).to_be_bytes());
    for &(x, y, w, h) in rects {
        out.extend_from_slice(&x.to_be_bytes());
        out.extend_from_slice(&y.to_be_bytes());
        out.extend_from_slice(&w.to_be_bytes());
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(&0i32.to_be_bytes()); // Raw
        for yy in y..y + h {
            for xx in x..x + w {
                let [r, g, b] = pattern_rgb(u32::from(xx), u32::from(yy));
                out.extend_from_slice(&[b, g, r, 0xFF]); // BGRX on the wire
            }
        }
    }
    stream.write_all(&out).is_ok()
}

fn accept_with_timeouts(listener: &TcpListener) -> Option<TcpStream> {
    let (stream, _) = listener.accept().ok()?;
    // Configure timeouts immediately after accept, before any request or read.
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    Some(stream)
}

fn server_thread(mut stream: TcpStream, state: Arc<ServerState>, opts: ServerOptions) {
    // ProtocolVersion.
    if stream.write_all(b"RFB 003.889\n").is_err() {
        return;
    }
    let mut version = [0u8; 12];
    if !read_exact(&mut stream, &mut version) {
        return;
    }
    *state.version.lock().unwrap() = Some(version.to_vec());

    // Security types [30, 33].
    if stream.write_all(&[2, 30, 33]).is_err() {
        return;
    }
    let mut choice = [0u8; 1];
    if !read_exact(&mut stream, &mut choice) {
        return;
    }
    *state.security_choice.lock().unwrap() = Some(choice[0]);
    if choice[0] != 30 {
        return;
    }

    // ARD exchange: gen u16, keylen u16, prime, server_pub.
    let prime_bytes = test_prime_bytes();
    let keylen = prime_bytes.len();
    let prime = BigUint::from_bytes_be(&prime_bytes);
    let gen = BigUint::from(2u32);
    let two = BigUint::from(2u32);
    let modulus = &prime - &two;
    let server_priv = (BigUint::from_bytes_be(&[0x5Cu8; 32]) % &modulus) + BigUint::one();
    let server_pub = gen.modpow(&server_priv, &prime);
    let mut head = Vec::new();
    head.extend_from_slice(&2u16.to_be_bytes());
    head.extend_from_slice(&(keylen as u16).to_be_bytes());
    if stream.write_all(&head).is_err()
        || stream.write_all(&prime_bytes).is_err()
        || stream.write_all(&padded(&server_pub, keylen)).is_err()
    {
        return;
    }
    let mut ciphertext = vec![0u8; 128];
    let mut client_pub_bytes = vec![0u8; keylen];
    if !read_exact(&mut stream, &mut ciphertext) || !read_exact(&mut stream, &mut client_pub_bytes)
    {
        return;
    }
    let client_pub = BigUint::from_bytes_be(&client_pub_bytes);
    let shared = client_pub.modpow(&server_priv, &prime);
    let key = md5_key(&padded(&shared, keylen));
    aes_decrypt(&key, &mut ciphertext);
    let user = upto_nul(&ciphertext[0..64]);
    let password = upto_nul(&ciphertext[64..128]);
    *state.creds.lock().unwrap() = Some((user.clone(), password.clone()));

    if user != opts.user || password != opts.password {
        let reason = b"invalid credentials";
        if stream.write_all(&1u32.to_be_bytes()).is_err()
            || stream
                .write_all(&(reason.len() as u32).to_be_bytes())
                .is_err()
            || stream.write_all(reason).is_err()
        {
            return;
        }
        return;
    }
    if stream.write_all(&0u32.to_be_bytes()).is_err() {
        return;
    }

    // ClientInit.
    let mut ci = [0u8; 1];
    if !read_exact(&mut stream, &mut ci) {
        return;
    }
    *state.client_init.lock().unwrap() = Some(ci[0]);

    // ServerInit: 64x48, BGRX-ish pixel format, name.
    let mut sinit = Vec::new();
    sinit.extend_from_slice(&W.to_be_bytes());
    sinit.extend_from_slice(&H.to_be_bytes());
    sinit.extend_from_slice(&[
        32, 24, 0, 1, // bpp, depth, big-endian, true-colour
        0, 255, 0, 255, 0, 255, // maxima
        16, 8, 0, // shifts
        0, 0, 0,
    ]);
    sinit.extend_from_slice(&(DESKTOP.len() as u32).to_be_bytes());
    sinit.extend_from_slice(DESKTOP.as_bytes());
    if stream.write_all(&sinit).is_err() {
        return;
    }

    loop {
        let mut ty = [0u8; 1];
        if !read_exact(&mut stream, &mut ty) {
            return;
        }
        match ty[0] {
            0 => {
                let mut rest = [0u8; 19];
                if !read_exact(&mut stream, &mut rest) {
                    return;
                }
                let mut full = vec![0u8];
                full.extend_from_slice(&rest);
                state.push_event(Ev::SetPixelFormat(full));
            }
            2 => {
                let mut rest = [0u8; 7];
                if !read_exact(&mut stream, &mut rest) {
                    return;
                }
                let mut full = vec![2u8];
                full.extend_from_slice(&rest);
                state.push_event(Ev::SetEncodings(full));
                if opts.close_after_settings {
                    return;
                }
            }
            3 => {
                let mut rest = [0u8; 9];
                if !read_exact(&mut stream, &mut rest) {
                    return;
                }
                let incremental = rest[0] != 0;
                let x = u16::from_be_bytes([rest[1], rest[2]]);
                let y = u16::from_be_bytes([rest[3], rest[4]]);
                let w = u16::from_be_bytes([rest[5], rest[6]]);
                let h = u16::from_be_bytes([rest[7], rest[8]]);
                state.push_event(Ev::UpdateRequest {
                    incremental,
                    x,
                    y,
                    w,
                    h,
                });
                if incremental {
                    if !send_update(&mut stream, &[(0, 0, 2, 2)]) {
                        return;
                    }
                } else if !send_update(&mut stream, &[(0, 0, W, H / 2)])
                    || !send_update(&mut stream, &[(0, H / 2, W, H - H / 2)])
                {
                    return;
                }
            }
            4 => {
                let mut rest = [0u8; 7];
                if !read_exact(&mut stream, &mut rest) {
                    return;
                }
                let keysym = u32::from_be_bytes([rest[3], rest[4], rest[5], rest[6]]);
                state.push_event(Ev::Key {
                    down: rest[0] != 0,
                    keysym,
                });
            }
            5 => {
                let mut rest = [0u8; 5];
                if !read_exact(&mut stream, &mut rest) {
                    return;
                }
                let x = u16::from_be_bytes([rest[1], rest[2]]);
                let y = u16::from_be_bytes([rest[3], rest[4]]);
                state.push_event(Ev::Pointer {
                    x,
                    y,
                    buttons: rest[0],
                });
            }
            _ => return,
        }
    }
}

impl FakeServer {
    fn start(opts: ServerOptions) -> FakeServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake server");
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(ServerState::default());
        let thread_state = Arc::clone(&state);
        let handle = thread::spawn(move || {
            if let Some(stream) = accept_with_timeouts(&listener) {
                server_thread(stream, thread_state, opts);
            }
        });
        FakeServer {
            port,
            state,
            handle: Some(handle),
        }
    }

    fn events(&self) -> Vec<Ev> {
        self.state.events.lock().unwrap().clone()
    }

    fn wait_until<F>(&self, mut pred: F, what: &str)
    where
        F: FnMut(&[Ev]) -> bool,
    {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut guard = self.state.events.lock().unwrap();
        loop {
            if pred(&guard) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                panic!("timed out waiting for {what}; events so far: {guard:?}");
            }
            let (next, _) = self.state.events_cv.wait_timeout(guard, remaining).unwrap();
            guard = next;
        }
    }

    fn join(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.join().expect("fake server thread panicked");
        }
    }
}

fn pointer_events(events: &[Ev]) -> Vec<(u16, u16, u8)> {
    events
        .iter()
        .filter_map(|e| match e {
            Ev::Pointer { x, y, buttons } => Some((*x, *y, *buttons)),
            _ => None,
        })
        .collect()
}

fn key_events(events: &[Ev]) -> Vec<(bool, u32)> {
    events
        .iter()
        .filter_map(|e| match e {
            Ev::Key { down, keysym } => Some((*down, *keysym)),
            _ => None,
        })
        .collect()
}

fn decode_png(png: &[u8]) -> (u32, u32, Vec<u8>) {
    let decoder = png::Decoder::new(Cursor::new(png));
    let mut reader = decoder.read_info().expect("png read_info");
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).expect("png next_frame");
    buf.truncate(info.line_size * info.height as usize);
    (info.width, info.height, buf)
}

fn creds(user: &str, password: &str) -> Credentials {
    Credentials {
        user: user.to_string(),
        password: password.to_string(),
    }
}

#[test]
fn full_session_against_fake_server() {
    let mut server = FakeServer::start(ServerOptions {
        user: "alice".to_string(),
        password: "s3cret!".to_string(),
        close_after_settings: false,
    });
    let viewer = Viewer::connect(
        "127.0.0.1",
        server.port,
        &creds("alice", "s3cret!"),
        Duration::from_secs(5),
    )
    .expect("connect");

    assert_eq!(
        &server.state.version.lock().unwrap().clone().unwrap()[..],
        b"RFB 003.889\n"
    );
    assert_eq!(*server.state.security_choice.lock().unwrap(), Some(30));
    assert_eq!(*server.state.client_init.lock().unwrap(), Some(1));
    assert_eq!(
        *server.state.creds.lock().unwrap(),
        Some(("alice".to_string(), "s3cret!".to_string()))
    );
    assert_eq!(viewer.size(), (u32::from(W), u32::from(H)));
    assert_eq!(viewer.desktop_name(), DESKTOP);
    assert!(viewer.is_alive());

    server.wait_until(
        |evs| {
            evs.len() >= 2
                && matches!(evs[0], Ev::SetPixelFormat(_))
                && matches!(evs[1], Ev::SetEncodings(_))
        },
        "SetPixelFormat + SetEncodings",
    );
    let evs = server.events();
    assert_eq!(
        evs[0],
        Ev::SetPixelFormat(vec![
            0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0
        ])
    );
    assert_eq!(evs[1], Ev::SetEncodings(vec![2, 0, 0, 1, 0, 0, 0, 0]));

    // Capture: server sends the full frame split across two updates.
    let frame = viewer.capture(Duration::from_secs(5)).expect("capture");
    assert_eq!(frame.width, u32::from(W));
    assert_eq!(frame.height, u32::from(H));
    assert_eq!(frame.rgb.len(), (W as usize) * (H as usize) * 3);
    for &(x, y) in &[
        (0u32, 0u32),
        (1, 0),
        (0, 1),
        (10, 20),
        (32, 24),
        (63, 47),
        (63, 0),
        (0, 47),
    ] {
        assert_eq!(frame.pixel(x, y), pattern_rgb(x, y), "pixel ({x},{y})");
    }
    assert_eq!(frame.pixel(64, 0), [0, 0, 0]);
    let expected_nonblack = (0..u32::from(H))
        .flat_map(|y| (0..u32::from(W)).map(move |x| pattern_rgb(x, y)))
        .filter(|px| px.iter().any(|&c| c > 8))
        .count() as f64
        / (u32::from(W) * u32::from(H)) as f64;
    assert!((frame.nonblack_fraction() - expected_nonblack).abs() < 1e-12);

    // PNG round trip (full size and 2x downscale).
    let (pw, ph, data) = decode_png(&frame.to_png(1));
    assert_eq!((pw, ph), (u32::from(W), u32::from(H)));
    assert_eq!(data, frame.rgb);
    let (pw, ph, data) = decode_png(&frame.to_png(2));
    assert_eq!((pw, ph), (u32::from(W) / 2, u32::from(H) / 2));
    let mut expected = Vec::new();
    for y in (0..u32::from(H)).step_by(2) {
        for x in (0..u32::from(W)).step_by(2) {
            expected.extend_from_slice(&pattern_rgb(x, y));
        }
    }
    assert_eq!(data, expected);

    server.wait_until(
        |evs| {
            evs.iter().any(|e| {
                matches!(
                    e,
                    Ev::UpdateRequest {
                        incremental: false,
                        ..
                    }
                )
            })
        },
        "non-incremental update request",
    );

    // Keepalive: incremental full-screen request.
    viewer.keepalive().expect("keepalive");
    server.wait_until(
        |evs| {
            evs.iter().any(|e| {
                matches!(
                    e,
                    Ev::UpdateRequest {
                        incremental: true,
                        x: 0,
                        y: 0,
                        w,
                        h,
                    } if *w == W && *h == H
                )
            })
        },
        "incremental update request",
    );

    // Click (move, down, up).
    viewer.click(10, 12).expect("click");
    server.wait_until(|evs| pointer_events(evs).len() >= 3, "click pointer events");
    assert_eq!(
        pointer_events(&server.events()),
        vec![(10, 12, 0), (10, 12, 1), (10, 12, 0)]
    );

    // type_text with lower, upper (shifted) and punctuation (shifted).
    viewer.type_text("aA!").expect("type_text");
    server.wait_until(|evs| key_events(evs).len() >= 10, "type_text key events");
    const SHIFT: u32 = 0xFFE1;
    assert_eq!(
        key_events(&server.events()),
        vec![
            (true, u32::from(b'a')),
            (false, u32::from(b'a')),
            (true, SHIFT),
            (true, u32::from(b'A')),
            (false, u32::from(b'A')),
            (false, SHIFT),
            (true, SHIFT),
            (true, u32::from(b'!')),
            (false, u32::from(b'!')),
            (false, SHIFT),
        ]
    );

    // Combo: Command+Shift+4.
    viewer.combo("Command+Shift+4").expect("combo");
    server.wait_until(|evs| key_events(evs).len() >= 16, "combo key events");
    assert_eq!(
        &key_events(&server.events())[10..],
        &[
            (true, 0xFFEB), // Command down
            (true, SHIFT),  // Shift down
            (true, u32::from(b'4')),
            (false, u32::from(b'4')),
            (false, SHIFT),  // Shift up
            (false, 0xFFEB), // Command up
        ]
    );

    // Combo: Control+a.
    viewer.combo("Control+a").expect("combo control+a");
    server.wait_until(|evs| key_events(evs).len() >= 20, "control+a key events");
    assert_eq!(
        &key_events(&server.events())[16..],
        &[
            (true, 0xFFE3),
            (true, u32::from(b'a')),
            (false, u32::from(b'a')),
            (false, 0xFFE3),
        ]
    );

    // Drag: down at start, interpolated moves, up at end.
    viewer.drag(2, 3, 20, 27, 3).expect("drag");
    server.wait_until(|evs| pointer_events(evs).len() >= 8, "drag pointer events");
    assert_eq!(
        &pointer_events(&server.events())[3..],
        &[(2, 3, 1), (8, 11, 1), (14, 19, 1), (20, 27, 1), (20, 27, 0)]
    );

    viewer.move_to(5, 6).expect("move_to");
    server.wait_until(
        |evs| pointer_events(evs).len() >= 9,
        "move_to pointer event",
    );
    assert_eq!(pointer_events(&server.events())[8], (5, 6, 0));

    // A second capture still works.
    let frame2 = viewer.capture(Duration::from_secs(5)).expect("capture 2");
    assert_eq!(frame2.pixel(63, 47), pattern_rgb(63, 47));

    viewer.close();
    server.join();
}

#[test]
fn wrong_password_is_auth_failed() {
    let mut server = FakeServer::start(ServerOptions {
        user: "alice".to_string(),
        password: "correct-horse".to_string(),
        close_after_settings: false,
    });
    match Viewer::connect(
        "127.0.0.1",
        server.port,
        &creds("alice", "wrong"),
        Duration::from_secs(5),
    ) {
        Err(Error::AuthFailed(msg)) => {
            assert!(msg.contains("invalid credentials"), "reason in: {msg}");
        }
        Err(other) => panic!("expected AuthFailed, got {other:?}"),
        Ok(_) => panic!("expected AuthFailed, connected"),
    }
    assert_eq!(
        *server.state.creds.lock().unwrap(),
        Some(("alice".to_string(), "wrong".to_string()))
    );
    server.join();
}

#[test]
fn server_close_marks_viewer_dead() {
    let mut server = FakeServer::start(ServerOptions {
        user: "alice".to_string(),
        password: "s3cret!".to_string(),
        close_after_settings: true,
    });
    let viewer = Viewer::connect(
        "127.0.0.1",
        server.port,
        &creds("alice", "s3cret!"),
        Duration::from_secs(5),
    )
    .expect("connect");
    assert_eq!(viewer.size(), (u32::from(W), u32::from(H)));

    let deadline = Instant::now() + Duration::from_secs(5);
    while viewer.is_alive() {
        assert!(
            Instant::now() < deadline,
            "viewer still alive after server close"
        );
        thread::yield_now();
    }

    match viewer.capture(Duration::from_millis(500)) {
        Err(Error::Closed) => {}
        Err(other) => panic!("expected Closed, got {other:?}"),
        Ok(_) => panic!("expected Closed from capture, got a frame"),
    }
    match viewer.keepalive() {
        Err(Error::Closed) => {}
        other => panic!("expected Closed from keepalive, got {other:?}"),
    }

    viewer.close();
    server.join();
}
