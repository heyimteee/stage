#!/usr/bin/env python3
"""job.py: run a shell script as glance-stage inside the Twin session, through the shared jobs folder.

    job.py --mode readonly NAME < script.sh
    job.py --mode apply    NAME < script.sh

The script is checked against guard rules before it leaves this machine. Every submitted script and
its output are logged under lab/twin/joblog/ for audit. Exit code = the job's exit code
(97 = refused by guard, 98 = timeout waiting for result).

This guard is a seatbelt for agents, not a security boundary: the real boundary is that
glance-stage is a non-admin account. The guard keeps jobs inside the Twin account and away from
machine-wide state that the console user would feel.
"""
import argparse, datetime, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(HERE, "joblog")
CONSOLE_USER = os.environ.get("STAGE_CONSOLE_USER", "consoleuser")
CONSOLE_USER_ESC = re.escape(CONSOLE_USER)
SSH_HOST = os.environ.get("STAGE_SSH_HOST", "mac-host")
JOBS = "/Users/Shared/glance-lab/jobs"
RESULTS = "/Users/Shared/glance-lab/results"

ALWAYS_DENY = [
    (r"\bsudo\b|\bsu\s|\bdoas\b", "privilege escalation"),
    (rf"gui/50[01]\b|user/50[01]\b|gui/\$\(id -u {CONSOLE_USER_ESC}|\bsystem/", "launchd domain other than the job's own"),
    (rf"/Users/{CONSOLE_USER_ESC}|~{CONSOLE_USER_ESC}|/Users/[^/S]", "console user's home"),
    (r"\b(pmset|caffeinate|networksetup|airport|blueutil|scutil|nvram|csrutil|systemsetup|kextload|kmutil|spctl|profiles|fdesetup|diskutil|tmutil)\b",
     "machine-wide power/network/security/disk tool"),
    (r"\b(shutdown|reboot|halt)\b", "power control"),
    (r"\bdscl\b.*-(create|delete|append|change|passwd|merge)", "directory service write"),
    (r"\btccutil\b", "privacy database"),
    (r"set\s+volume|SwitchAudioSource|\bbrightness\b|NightShift|CoreBrightness|nowplaying-cli|media-control|MRMediaRemote",
     "shared audio/display/media state"),
    (r"[Dd]iscord", "Discord must never be touched"),
    (r"\b(curl|wget|nc|ssh|scp|rsync)\b", "network access from the Twin"),
    (r"/Applications/Glance\.app", "the installed Glance app"),
    (r"\bkillall\b|\bpkill\b", "name-based kill (use launchctl or a checked PID)"),
    (r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*\s+(/|~|\$HOME)\s*($|[;&|])", "recursive delete of a root"),
]
READONLY_DENY = [
    (r"\blaunchctl\s+(disable|enable|bootout|bootstrap|kickstart|kill|unload|load|remove|submit|asuser|setenv|unsetenv|config)\b",
     "launchctl change"),
    (r"\bdefaults\b(\s+-currentHost)?\s+(write|delete|import|rename)\b", "preferences write"),
    (r"\bkill\b", "kill"),
    (r"\b(rm|mv|cp|ln|chmod|chown|chflags|touch|mkdir|rmdir|install|ditto|tee|truncate|plutil\s+-(replace|insert|remove|convert))\b",
     "filesystem change"),
    (r"\b(osascript|open|mdutil|sfltool|lsregister|killall)\b", "UI/system action"),
    (r">>?\s*(?!/dev/null|&)", "redirect to a file"),
]


def check(script, mode):
    rules = ALWAYS_DENY + (READONLY_DENY if mode == "readonly" else [])
    hits = []
    for n, line in enumerate(script.splitlines(), 1):
        code = line.split("#", 1)[0] if not line.lstrip().startswith("#!") else ""
        for pat, why in rules:
            if re.search(pat, code):
                hits.append(f"line {n}: {why}: {line.strip()[:120]}")
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["readonly", "apply"], required=True)
    ap.add_argument("--timeout", type=int, default=320)
    ap.add_argument("name")
    a = ap.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", a.name):
        sys.exit("name must be lowercase letters, digits, dashes")
    script = sys.stdin.read()
    os.makedirs(LOG, exist_ok=True)
    jid = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-") + a.name
    hits = check(script, a.mode)
    with open(os.path.join(LOG, jid + ".sh"), "w") as f:
        f.write(f"# mode={a.mode}\n" + script)
    if hits:
        msg = "REFUSED by guard:\n  " + "\n  ".join(hits)
        open(os.path.join(LOG, jid + ".out"), "w").write(msg + "\n")
        print(msg, file=sys.stderr)
        sys.exit(97)
    header = "set -u\n[ \"$(id -un)\" = glance-stage ] || exit 65\n"
    if a.mode == "readonly":
        header += "# readonly job\n"
    remote = (f"umask 027; cat > {JOBS}/{jid}.tmp && mv {JOBS}/{jid}.tmp {JOBS}/{jid}.job; "
              f"for i in $(seq 1 {a.timeout * 2}); do [ -e {RESULTS}/{jid}.rc ] && break; sleep 0.5; done; "
              f"if [ -e {RESULTS}/{jid}.rc ]; then cat {RESULTS}/{jid}.out; exit $(cat {RESULTS}/{jid}.rc); "
              f"else echo 'TIMEOUT waiting for result'; exit 98; fi")
    p = subprocess.run(["ssh", SSH_HOST, remote], input=(header + script).encode(),
                       capture_output=True, timeout=a.timeout + 60)
    out = p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace")
    open(os.path.join(LOG, jid + ".out"), "w").write(out + f"\n# rc={p.returncode}\n")
    sys.stdout.write(out)
    sys.exit(p.returncode)


if __name__ == "__main__":
    main()
