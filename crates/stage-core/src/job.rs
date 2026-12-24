//! Jobs: shell scripts run as the stage account by the in-stage runner.
//! Transport: `ssh <mac>` as the console user writes `<jobs>/<id>.job` atomically (via rename) and
//! waits for `<results>/<id>.rc`; the runner (launchd WatchPaths) executes it as the stage account.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::guard::{self, Mode};
use crate::{stamp, Config, Error, Result};

#[derive(Debug, Clone)]
pub struct JobResult {
    pub id: String,
    pub rc: i32,
    pub output: String,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-')
}

fn audit_dir(cfg: &Config) -> PathBuf {
    cfg.evidence_root().join("joblog")
}

/// Run `script` as the stage account. Refused scripts never leave this machine.
pub fn run(
    cfg: &Config,
    mode: Mode,
    name: &str,
    script: &str,
    timeout_s: u64,
) -> Result<JobResult> {
    if !valid_name(name) {
        return Err(Error::Config(format!(
            "job name {name:?}: use lowercase letters, digits, dashes"
        )));
    }
    let id = format!("{}-{}", stamp(), name);
    let dir = audit_dir(cfg);
    std::fs::create_dir_all(&dir)?;
    let mode_s = if mode == Mode::Apply {
        "apply"
    } else {
        "readonly"
    };
    std::fs::write(
        dir.join(format!("{id}.sh")),
        format!("# mode={mode_s}\n{script}"),
    )?;

    let hits = guard::check_for_console_user(script, mode, &cfg.mac.console_user);
    if !hits.is_empty() {
        std::fs::write(
            dir.join(format!("{id}.out")),
            format!("REFUSED\n{}\n", hits.join("\n")),
        )?;
        return Err(Error::Refused(hits));
    }

    let header = format!(
        "# stage-timeout={timeout_s}\nset -u\n[ \"$(id -un)\" = {acct} ] || exit 65\n",
        acct = cfg.stage.account
    );
    let jobs = cfg.jobs_dir();
    let res = cfg.results_dir();
    let polls = timeout_s * 2 + 60;
    // Refuse at once when the stage is logged out. The session's loginwindow runs with real uid 0
    // and effective uid = the stage account, so match the effective uid (`ps -U`/`pgrep -U`
    // select by real uid and never see it). Refuse (no runner would pick the job up, and a queued
    // job would run unexpectedly at the next login), and dequeue a job nobody picked up.
    let remote = format!(
        "umask 027; ps -axo uid=,comm= | awk -v u={uid} '$1==u && $2 ~ /\\/loginwindow$/ {{f=1}} END {{exit !f}}' || {{ cat >/dev/null; echo 'STAGE: the stage is down (logged out)'; exit 97; }}; \
         cat > {jobs}/{id}.tmp && mv {jobs}/{id}.tmp {jobs}/{id}.job; \
         i=0; while [ $i -lt {polls} ]; do [ -e {res}/{id}.rc ] && break; sleep 0.5; i=$((i+1)); done; \
         if [ -e {res}/{id}.rc ]; then cat {res}/{id}.out; exit $(cat {res}/{id}.rc); \
         else rm -f {jobs}/{id}.job; echo 'STAGE: timeout waiting for job result'; exit 98; fi",
        uid = cfg.stage.uid
    );
    let host = cfg.mac.ssh_target().ok_or_else(|| {
        Error::Config(
            "remote-controller command requires [mac].ssh_host (local v2 uses the daemon)".into(),
        )
    })?;
    let mut child = Command::new("ssh")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg(host)
        .arg(remote)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let Some(mut stdin) = child.stdin.take() else {
        return Err(Error::Command(String::from("ssh stdin is not piped")));
    };
    stdin.write_all(format!("{header}{script}").as_bytes())?;
    let out = child.wait_with_output()?;
    let mut output = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    let err: String = err
        .lines()
        .filter(|l| !l.contains("Pseudo-terminal will not be allocated"))
        .collect::<Vec<_>>()
        .join("\n");
    if !err.is_empty() {
        output.push_str(&err);
        output.push('\n');
    }
    let rc = out.status.code().unwrap_or(1);
    std::fs::write(
        dir.join(format!("{id}.out")),
        format!("{output}\n# rc={rc}\n"),
    )?;
    if rc == 98 {
        return Err(Error::Timeout(format!("job {id}")));
    }
    if rc == 97 {
        return Err(Error::Config(format!(
            "job {id}: the stage is down (logged out); run `stage up` or use the gate flow"
        )));
    }
    Ok(JobResult { id, rc, output })
}

#[cfg(test)]
mod tests {
    #[test]
    fn names() {
        assert!(super::valid_name("trim-b1"));
        assert!(!super::valid_name("Bad"));
        assert!(!super::valid_name("-x"));
        assert!(!super::valid_name("a/b"));
    }
}
