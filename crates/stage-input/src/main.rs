//! stage-input: real input into the stage's own GUI session, from inside the stage.
//!
//! Runs as the stage account on the Mac and connects to Screen Sharing on 127.0.0.1 as that same
//! account, so every event is genuine HID-level input to the stage's session (the console user's
//! cursor and keyboard are never involved, and no Accessibility/PostEvent grant is needed).
//! Coordinates are logical points, top-left origin (AppKit's top-down screen space), scaled by
//! STAGE_INPUT_SCALE (default: framebuffer width / STAGE_INPUT_POINTS_WIDE, else 2).
//!
//!   stage-input [--settle S] ACTION [, ACTION]...
//!   ACTION: click X Y | rclick X Y | move X Y | drag X1 Y1 X2 Y2 | key NAME | type TEXT |
//!           combo MOD+KEY | wait S | size
//! A whole sequence runs over ONE connection: every new Screen Sharing connection makes macOS
//! show a "screen is being controlled" banner, which dismisses an open menu. `--settle S`
//! (default 1.0) waits after connecting so the banner is up before the first action.
//! The stage password is read from $HOME/.stage-input.secret (mode 0600, the stage's own file).
//!
//!   stage-input [--settle S] serve
//! keeps ONE connection and reads one action per stdin line, answering `ok` or `err MESSAGE` on
//! stdout after the event is sent: move X Y | down X Y | up X Y | scroll X Y TICKS |
//! keydown NAME | keyup NAME | key NAME | quit. A move while the button is down keeps it down
//! (a drag). EOF or `quit` releases anything still held and closes the connection.
#![deny(unsafe_code)] // one exception: the CoreGraphics cursor readout (mod cursor)
use std::time::Duration;

use stage_rfb::{keysym, Credentials, Viewer};

fn die(msg: &str) -> ! {
    eprintln!("stage-input: {msg}");
    std::process::exit(2)
}

#[expect(
    clippy::disallowed_methods,
    reason = "input timing pacing and settle waits"
)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        die("usage: stage-input click|rclick|move X Y | drag X1 Y1 X2 Y2 | key NAME | type TEXT | combo SPEC | size");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| die("HOME unset"));
    let user = std::env::var("USER").unwrap_or_else(|_| die("USER unset"));
    if user == "root" {
        die("refusing to run as root");
    }
    let secret = std::fs::read_to_string(format!("{home}/.stage-input.secret"))
        .unwrap_or_else(|e| die(&format!("read {home}/.stage-input.secret: {e}")));
    let host = std::env::var("STAGE_INPUT_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    // Only this machine: binding a socket succeeds only for one of its own addresses.
    let local = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .ok()
            .is_some_and(|ip| std::net::UdpSocket::bind((ip, 0)).is_ok());
    if !local {
        die("stage-input only drives a session on this machine");
    }
    let creds = Credentials {
        user,
        password: secret.trim_end_matches('\n').to_string(),
    };
    let v = Viewer::connect(&host, 5900, &creds, Duration::from_secs(15))
        .unwrap_or_else(|e| die(&format!("connect: {e}")));
    let (fw, _fh) = v.size();
    let scale = std::env::var("STAGE_INPUT_SCALE")
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .or_else(|| {
            std::env::var("STAGE_INPUT_POINTS_WIDE")
                .ok()
                .and_then(|s| s.parse::<f64>().ok())
                .map(|w| f64::from(fw) / w)
        })
        .unwrap_or(2.0);
    let mut rest: Vec<String> = args.clone();
    let mut settle = 1.0f64;
    if rest.first().map(String::as_str) == Some("--settle") {
        settle = rest
            .get(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| die("--settle needs seconds"));
        rest.drain(0..2);
    }
    std::thread::sleep(Duration::from_secs_f64(settle.clamp(0.0, 10.0)));
    // A cold Screen Sharing agent (no other viewer connected) silently drops the first input
    // (SPEC fact 18). Prove input is live before acting, or fail loudly.
    if let Err(e) = warm_input(&v, scale) {
        v.close();
        die(&e);
    }
    if rest.first().map(String::as_str) == Some("serve") {
        serve(&v, scale);
        std::thread::sleep(Duration::from_millis(150));
        v.close();
        return;
    }
    let mut result: Result<(), stage_rfb::Error> = Ok(());
    for action in rest.split(|a| a == ",") {
        if action.is_empty() {
            continue;
        }
        let num = |i: usize| -> u16 {
            let p: f64 = action
                .get(i)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| die("missing coordinate"));
            (p * scale).round().clamp(0.0, 65535.0) as u16
        };
        result = match action[0].as_str() {
            "click" => v.click(num(1), num(2)),
            "rclick" => {
                let (x, y) = (num(1), num(2));
                v.move_to(x, y)
                    .and_then(|_| {
                        std::thread::sleep(Duration::from_millis(120));
                        v.pointer(x, y, 4)
                    })
                    .and_then(|_| {
                        std::thread::sleep(Duration::from_millis(80));
                        v.pointer(x, y, 0)
                    })
            }
            "move" => v.move_to(num(1), num(2)),
            "scroll" => {
                let (x, y) = (num(1), num(2));
                let ticks: i32 = action
                    .get(3)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| die("scroll needs TICKS"));
                // RFB wheel: button 4 (mask 8) is up, button 5 (mask 16) is down; press+release per tick.
                let mask: u8 = if ticks < 0 { 8 } else { 16 };
                let mut r = v.move_to(x, y);
                for _ in 0..ticks.unsigned_abs().min(200) {
                    if r.is_err() {
                        break;
                    }
                    r = v.pointer(x, y, mask).and_then(|_| v.pointer(x, y, 0));
                    std::thread::sleep(Duration::from_millis(20));
                }
                r
            }
            "drag" => v.drag(num(1), num(2), num(3), num(4), 20),
            "key" => {
                let name = action.get(1).unwrap_or_else(|| die("missing key"));
                v.key(keysym(name).unwrap_or_else(|| die(&format!("unknown key {name}"))))
            }
            "type" => v.type_text(&action[1..].join(" ")),
            "combo" => v.combo(
                action
                    .get(1)
                    .map(String::as_str)
                    .unwrap_or_else(|| die("missing combo")),
            ),
            "wait" => {
                let secs: f64 = action
                    .get(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| die("wait needs seconds"));
                std::thread::sleep(Duration::from_secs_f64(secs.clamp(0.0, 30.0)));
                Ok(())
            }
            "size" => {
                println!("{fw} {}", v.size().1);
                Ok(())
            }
            other => die(&format!("unknown action {other}")),
        };
        if result.is_err() {
            break;
        }
    }
    let r = result;
    // Let the last event reach the server before the connection closes.
    std::thread::sleep(Duration::from_millis(150));
    v.close();
    if let Err(e) = r {
        die(&format!("{e}"));
    }
}

/// The line protocol behind `serve`. Every answer is written after the event went out, so the
/// caller can time down/up and key transitions exactly as it would with CGEventPost.
#[expect(
    clippy::disallowed_methods,
    reason = "input timing pacing and settle waits"
)]
fn serve(v: &Viewer, scale: f64) {
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut buttons: u8 = 0;
    let mut last = (0u16, 0u16);
    let mut held_keys: Vec<u32> = Vec::new();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(&verb) = words.first() else { continue };
        if verb == "quit" {
            break;
        }
        let point = |i: usize| -> Option<u16> {
            words
                .get(i)
                .and_then(|s| s.parse::<f64>().ok())
                .map(|p| (p * scale).round().clamp(0.0, 65535.0) as u16)
        };
        let xy = || -> Result<(u16, u16), String> {
            Ok((point(1).ok_or("missing x")?, point(2).ok_or("missing y")?))
        };
        let key = |i: usize| -> Result<u32, String> {
            let name = words.get(i).ok_or("missing key")?;
            keysym(name).ok_or_else(|| format!("unknown key {name}"))
        };
        let result: Result<(), String> = (|| match verb {
            "move" => {
                last = xy()?;
                v.pointer(last.0, last.1, buttons)
                    .map_err(|e| e.to_string())
            }
            "down" => {
                last = xy()?;
                buttons |= 1;
                v.pointer(last.0, last.1, buttons)
                    .map_err(|e| e.to_string())
            }
            "up" => {
                last = xy()?;
                buttons &= !1;
                v.pointer(last.0, last.1, buttons)
                    .map_err(|e| e.to_string())
            }
            "scroll" => {
                last = xy()?;
                let ticks: i32 = words
                    .get(3)
                    .and_then(|s| s.parse().ok())
                    .ok_or("scroll needs TICKS")?;
                // RFB wheel: button 4 (mask 8) up, button 5 (mask 16) down.
                let wheel: u8 = if ticks < 0 { 8 } else { 16 };
                v.pointer(last.0, last.1, buttons)
                    .map_err(|e| e.to_string())?;
                for _ in 0..ticks.unsigned_abs().min(200) {
                    v.pointer(last.0, last.1, buttons | wheel)
                        .and_then(|_| v.pointer(last.0, last.1, buttons))
                        .map_err(|e| e.to_string())?;
                    std::thread::sleep(Duration::from_millis(15));
                }
                Ok(())
            }
            "keydown" => {
                let k = key(1)?;
                held_keys.push(k);
                v.key_event(true, k).map_err(|e| e.to_string())
            }
            "keyup" => {
                let k = key(1)?;
                held_keys.retain(|held| *held != k);
                v.key_event(false, k).map_err(|e| e.to_string())
            }
            "key" => v.key(key(1)?).map_err(|e| e.to_string()),
            other => Err(format!("unknown action {other}")),
        })();
        let answer = match result {
            Ok(()) => "ok".to_owned(),
            Err(e) => format!("err {e}"),
        };
        if writeln!(stdout, "{answer}")
            .and_then(|_| stdout.flush())
            .is_err()
        {
            break;
        }
    }
    // Never leave a button or key held in the session.
    for k in held_keys {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "final key release during input-loop shutdown has no error channel; the session is ending"
        )]
        let _ = v.key_event(false, k);
    }
    if buttons != 0 {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "final button release during input-loop shutdown has no error channel; the session is ending"
        )]
        let _ = v.pointer(last.0, last.1, 0);
    }
}

#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "CoreGraphics FFI is the only way to read this session's cursor"
)]
mod cursor {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventCreate(source: *const std::ffi::c_void) -> *const std::ffi::c_void;
        fn CGEventGetLocation(event: *const std::ffi::c_void) -> CGPoint;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const std::ffi::c_void);
    }

    /// This session's cursor, in global points with a top-left origin (stage-input's space).
    pub fn location() -> Option<(f64, f64)> {
        // SAFETY: CGEventCreate(NULL) returns a new event (or NULL) that we release once; the
        // location read has no other preconditions.
        unsafe {
            let event = CGEventCreate(std::ptr::null());
            if event.is_null() {
                return None;
            }
            let p = CGEventGetLocation(event);
            CFRelease(event);
            Some((p.x, p.y))
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod cursor {
    pub fn location() -> Option<(f64, f64)> {
        None
    }
}

/// Nudge the cursor one point and wait until this session reports it there, re-sending for up to
/// 5 s; then put it back. Proves the connection's input reaches the session.
#[expect(
    clippy::disallowed_methods,
    reason = "input timing pacing and settle waits"
)]
fn warm_input(v: &Viewer, scale: f64) -> Result<(), String> {
    let Some((x, y)) = cursor::location() else {
        if std::env::var_os("STAGE_INPUT_DEBUG").is_some() {
            eprintln!("stage-input: no cursor readout; warm-up skipped");
        }
        return Ok(()); // no local readout (not macOS): nothing to prove against
    };
    let to_px = |p: f64| (p * scale).round().clamp(0.0, 65535.0) as u16;
    let (tx, ty) = (if x >= 1.0 { x - 1.0 } else { x + 1.0 }, y);
    let started = std::time::Instant::now();
    let deadline = started + Duration::from_secs(5);
    loop {
        v.pointer(to_px(tx), to_px(ty), 0)
            .map_err(|e| e.to_string())?;
        std::thread::sleep(Duration::from_millis(100));
        let arrived = cursor::location()
            .is_some_and(|(cx, cy)| (cx - tx).abs() < 0.75 && (cy - ty).abs() < 0.75);
        if arrived {
            if std::env::var_os("STAGE_INPUT_DEBUG").is_some() {
                eprintln!(
                    "stage-input: input live after {} ms",
                    started.elapsed().as_millis()
                );
            }
            v.pointer(to_px(x), to_px(y), 0)
                .map_err(|e| e.to_string())?;
            std::thread::sleep(Duration::from_millis(50));
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "input is not reaching this session (cursor stayed at {x},{y} after 5 s of nudges)"
            ));
        }
    }
}
