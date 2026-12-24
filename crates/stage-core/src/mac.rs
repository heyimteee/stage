//! Console-side operations over `ssh <mac>` as the console user: install the lab helper, watchdog,
//! snapshots, deploy. All of these are read-only towards the console session except writing files
//! under the lab directory and the shared stage folder.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{Config, Error, Result};

fn ssh_host(cfg: &Config) -> Result<&str> {
    cfg.mac.ssh_target().ok_or_else(|| {
        Error::Config(
            "remote-controller operation requires [mac].ssh_host (local v2 uses the daemon)".into(),
        )
    })
}

/// Run a bash script on the Mac as the console user; returns (rc, stdout+stderr).
pub fn ssh(cfg: &Config, script: &str) -> Result<(i32, String)> {
    let host = ssh_host(cfg)?;
    let mut child = Command::new("ssh")
        .args(["-o", "BatchMode=yes", host, "bash -s"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let Some(mut stdin) = child.stdin.take() else {
        return Err(Error::Command(String::from("ssh stdin is not piped")));
    };
    stdin.write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    for l in String::from_utf8_lossy(&out.stderr).lines() {
        if !l.contains("Pseudo-terminal will not be allocated") {
            s.push_str(l);
            s.push('\n');
        }
    }
    Ok((out.status.code().unwrap_or(1), s))
}

fn ssh_ok(cfg: &Config, script: &str) -> Result<String> {
    let (rc, out) = ssh(cfg, script)?;
    if rc != 0 {
        return Err(Error::Command(format!("rc {rc}: {}", out.trim())));
    }
    Ok(out)
}

fn lab(cfg: &Config, args: &str) -> Result<String> {
    ssh_ok(
        cfg,
        &format!(
            "STAGE_UID={} bash \"$HOME/{}/lab.sh\" {args}\n",
            cfg.stage.uid, cfg.mac.lab_dir
        ),
    )
}

fn scp(cfg: &Config, local: &Path, remote: &str) -> Result<()> {
    let host = ssh_host(cfg)?;
    let st = Command::new("scp")
        .args(["-q", "-o", "BatchMode=yes"])
        .arg(local)
        .arg(format!("{host}:{remote}"))
        .status()?;
    if !st.success() {
        return Err(Error::Command(format!("scp {} failed", local.display())));
    }
    Ok(())
}

/// Copy `mac/` helpers into the lab dir and the shared folder, build the Swift tools.
pub fn install(cfg: &Config, mac_src: &Path) -> Result<String> {
    let lab_dir = &cfg.mac.lab_dir;
    ssh_ok(
        cfg,
        &format!("mkdir -p \"$HOME/{lab_dir}\" && chmod 700 \"$HOME/{lab_dir}\"\n"),
    )?;
    for f in [
        "lab.sh",
        "watchprobe.swift",
        "consolestate.swift",
        "panelprobe.swift",
    ] {
        scp(cfg, &mac_src.join(f), &format!("{lab_dir}/{f}"))?;
    }
    for f in ["runner.sh", "boot.sh"] {
        scp(cfg, &mac_src.join(f), &format!("{}/{f}", cfg.apps_dir()))?;
    }
    // Stage-side tools (run as the stage account from the shared apps folder).
    for f in ["sessioninfo", "winlist", "e2probe"] {
        scp(
            cfg,
            &mac_src.join("tools").join(format!("{f}.swift")),
            &format!("{}/{f}.swift", cfg.apps_dir()),
        )?;
    }
    ssh_ok(
        cfg,
        &format!(
            "set -e; cd '{apps}'; for t in sessioninfo winlist e2probe; do xcrun swiftc -O $t.swift -o $t 2> $t.build.log || {{ cat $t.build.log; exit 1; }}; chmod 750 $t; done\n",
            apps = cfg.apps_dir()
        ),
    )?;
    ssh_ok(
        cfg,
        &format!(
            "set -e; cd \"$HOME/{lab_dir}\"; chmod 700 lab.sh\n\
             for t in watchprobe consolestate panelprobe; do xcrun swiftc -O $t.swift -o $t 2> $t.build.log || {{ cat $t.build.log; exit 1; }}; done\n\
             chmod 640 {apps}/runner.sh {apps}/boot.sh\n\
             echo installed: $(ls)\n",
            apps = cfg.apps_dir()
        ),
    )
}

pub fn watch_start(cfg: &Config, secs: u64) -> Result<String> {
    lab(cfg, &format!("watch-start {secs}"))
}
pub fn watch_stop(cfg: &Config) -> Result<String> {
    lab(cfg, "watch-stop")
}
pub fn watch_alive(cfg: &Config) -> Result<bool> {
    Ok(lab(cfg, "watch-alive")?.trim() == "1")
}
pub fn event(cfg: &Config, name: &str) -> Result<()> {
    lab(cfg, &format!("event {name}")).map(|_| ())
}
pub fn report(cfg: &Config, from: Option<i64>, to: Option<i64>) -> Result<serde_json::Value> {
    let out = lab(
        cfg,
        &format!(
            "report {} {}",
            from.unwrap_or(0),
            to.unwrap_or(99_999_999_999)
        ),
    )?;
    serde_json::from_str(out.trim())
        .map_err(|e| Error::Command(format!("report parse: {e}: {out}")))
}
pub fn snap(cfg: &Config, label: &str) -> Result<serde_json::Value> {
    check_label(label)?;
    let out = lab(cfg, &format!("snap {label}"))?;
    serde_json::from_str(out.trim()).map_err(|e| Error::Command(format!("snap parse: {e}: {out}")))
}
pub fn diff(cfg: &Config, a: &str, b: &str) -> Result<serde_json::Value> {
    check_label(a)?;
    check_label(b)?;
    let out = lab(cfg, &format!("diff {a} {b}"))?;
    serde_json::from_str(out.trim()).map_err(|e| Error::Command(format!("diff parse: {e}: {out}")))
}
pub fn stage_session(cfg: &Config) -> Result<bool> {
    Ok(lab(cfg, "stage-session")?.trim() == "1")
}

/// Shadow preflight JSON from the console lab: watchdog, hidden watcher pid/VIOLATION,
/// consolestate frontmost, panelprobe geometry and Shadow lockfile presence (read-only).
pub fn shadow_preflight(cfg: &Config) -> Result<serde_json::Value> {
    let out = lab(cfg, "shadow-preflight")?;
    serde_json::from_str(out.trim())
        .map_err(|e| Error::Command(format!("shadow-preflight parse: {e}: {out}")))
}

/// Raw panelprobe JSON for `NSScreen.main` on the console display (read-only).
pub fn panel_info(cfg: &Config) -> Result<serde_json::Value> {
    let out = lab(cfg, "panel-info")?;
    serde_json::from_str(out.trim())
        .map_err(|e| Error::Command(format!("panel-info parse: {e}: {out}")))
}

/// Create the Shadow lockfile under the console lab dir; a plain timestamp marker. The CLI
/// removes it on every exit path. Existing lockfiles make shadow-preflight refuse a new run.
pub fn shadow_lock_acquire(cfg: &Config) -> Result<()> {
    ssh_ok(
        cfg,
        &format!(
            "set -e; mkdir -p \"$HOME/{lab}/watch\"; date +%s > \"$HOME/{lab}/shadow.lock\"\n",
            lab = cfg.mac.lab_dir
        ),
    )
    .map(|_| ())
}

pub fn shadow_lock_release(cfg: &Config) -> Result<()> {
    ssh_ok(
        cfg,
        &format!("rm -f \"$HOME/{lab}/shadow.lock\"\n", lab = cfg.mac.lab_dir),
    )
    .map(|_| ())
}

/// Run a Shadow script on the console user session with a wall-clock timeout (seconds).
pub fn ssh_timeout(cfg: &Config, script: &str, secs: u64) -> Result<(i32, String)> {
    let host = ssh_host(cfg)?;
    let mut child = Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            host,
            &format!("/usr/bin/timeout -k 10 {secs} bash -s"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let Some(mut stdin) = child.stdin.take() else {
        return Err(Error::Command(String::from("ssh stdin is not piped")));
    };
    stdin.write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    for l in String::from_utf8_lossy(&out.stderr).lines() {
        if !l.contains("Pseudo-terminal will not be allocated") {
            s.push_str(l);
            s.push('\n');
        }
    }
    Ok((out.status.code().unwrap_or(1), s))
}

fn check_label(l: &str) -> Result<()> {
    if l.is_empty()
        || !l
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Error::Config(format!("bad snapshot label {l:?}")));
    }
    Ok(())
}

/// Rsync a local (Linux) directory to a console-owned path on the Mac (headless, no GUI).
pub fn rsync_to_mac(cfg: &Config, local: &Path, mac_dest: &str, excludes: &[&str]) -> Result<()> {
    if mac_dest.contains('\'') || mac_dest.starts_with("/Applications") {
        return Err(Error::Config("rsync: bad destination".into()));
    }
    let mut cmd = Command::new("rsync");
    cmd.args(["-a", "--delete"]);
    for e in excludes {
        cmd.arg(format!("--exclude={e}"));
    }
    let host = ssh_host(cfg)?;
    let mut src = local.as_os_str().to_owned();
    src.push("/");
    let st = cmd.arg(src).arg(format!("{host}:{mac_dest}/")).status()?;
    if !st.success() {
        return Err(Error::Command(format!(
            "rsync {} -> {mac_dest} failed",
            local.display()
        )));
    }
    Ok(())
}

/// Stage a console-side path in the shared transfer folder (group-readable) for a stage job to copy.
pub fn stage_xfer(cfg: &Config, mac_src: &str, name: &str) -> Result<String> {
    if mac_src.contains('\'') || name.contains('/') || name.contains('\'') || name.is_empty() {
        return Err(Error::Config("xfer: bad path or name".into()));
    }
    if mac_src.starts_with("/Applications/") {
        return Err(Error::Config("xfer: never from /Applications".into()));
    }
    let dest = format!("{}/xfer/{name}", cfg.stage.shared);
    ssh_ok(
        cfg,
        &format!(
            "set -e; src='{mac_src}'; dest='{dest}'\n\
             [ -e \"$src\" ] || {{ echo \"missing $src\"; exit 1; }}\n\
             mkdir -p '{shared}/xfer'; chgrp $(stat -f %Sg '{shared}') '{shared}/xfer'; chmod 2770 '{shared}/xfer'\n\
             rm -rf \"$dest\"; ditto \"$src\" \"$dest\"\n\
             chgrp -R $(stat -f %Sg '{shared}') \"$dest\"; chmod -R g+rX,o-rwx \"$dest\"\n\
             xattr -dr com.apple.quarantine \"$dest\" 2>/dev/null || true\n\
             echo \"$dest\"\n",
            shared = cfg.stage.shared
        ),
    )
    .map(|s| s.trim().to_string())
}

/// Remove a transfer copy (console side).
pub fn clear_xfer(cfg: &Config, name: &str) -> Result<()> {
    if name.contains('/') || name.contains('\'') || name.is_empty() {
        return Err(Error::Config("xfer: bad name".into()));
    }
    ssh_ok(cfg, &format!("rm -rf '{}/xfer/{name}'\n", cfg.stage.shared)).map(|_| ())
}

/// Copy something that already exists on the Mac (built under the console account) into the
/// shared apps folder so the stage account can read and run it.
pub fn deploy(cfg: &Config, mac_path: &str, name: &str) -> Result<String> {
    if mac_path.contains('\'') || name.contains('/') || name.contains('\'') || name.is_empty() {
        return Err(Error::Config("deploy: bad path or name".into()));
    }
    if mac_path.starts_with("/Applications/") {
        return Err(Error::Config(
            "deploy: never from /Applications (installed apps are off limits)".into(),
        ));
    }
    let dest = format!("{}/{name}", cfg.apps_dir());
    ssh_ok(
        cfg,
        &format!(
            "set -e; src='{mac_path}'; dest='{dest}'\n\
             [ -e \"$src\" ] || {{ echo \"missing $src\"; exit 1; }}\n\
             rm -rf \"$dest.tmp\"; ditto \"$src\" \"$dest.tmp\"\n\
             chmod -R g+rX,o-rwx \"$dest.tmp\"; chgrp -R $(stat -f %Sg '{apps}') \"$dest.tmp\"\n\
             xattr -dr com.apple.quarantine \"$dest.tmp\" 2>/dev/null || true\n\
             rm -rf \"$dest\"; mv \"$dest.tmp\" \"$dest\"\n\
             echo \"deployed $dest ($(du -sh \"$dest\" | cut -f1))\"\n",
            apps = cfg.apps_dir()
        ),
    )
}
