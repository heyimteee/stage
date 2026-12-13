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
#![forbid(unsafe_code)]
use std::time::Duration;

use stage_rfb::{keysym, Credentials, Viewer};

fn die(msg: &str) -> ! {
    eprintln!("stage-input: {msg}");
    std::process::exit(2)
}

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
    if host != "127.0.0.1" && host != "localhost" {
        die("stage-input only drives the local session");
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
