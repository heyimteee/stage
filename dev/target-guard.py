#!/usr/bin/env python3
"""Keep Stage development build output inside a disk budget.

Runs periodically (systemd/stage-target-guard@.timer, every 5 minutes) and before every lead gate. Each pass:

1. Finds every Cargo build directory of this repository: target dirs of the main checkout and
   every worktree, build dirs directly under .worktrees/ (lead gate dirs), target dirs left
   behind by removed worktrees, and stray Stage build dirs in the temp directories (recognised
   by fingerprints of this workspace's crates).
2. A build directory is BUSY while cargo holds its build lock, while any live process runs
   from it, works in it, names it in its arguments or points CARGO_TARGET_DIR at it, or while a
   cargo/rustc process works inside the worktree that owns it (cargo releases the build lock
   while tests run, so the lock alone is not enough). Busy directories are never touched. The
   check is repeated under cargo's lock immediately before acting, so a build that starts
   mid-pass either blocks on the lock or is seen.
3. Removes orphaned build dirs (their worktree is gone) and idle stray dirs.
4. Enforces budgets on idle directories, smallest action first:
   a. drop incremental caches and dependency artifacts older than --stale-hours;
   b. if a directory is still over --dir-cap, the total is over --total-cap, or free disk is
      under --min-free, wipe whole idle directories, largest first.
5. Removes Stage test temp roots older than --temp-max-age that no live process references.

Only build output and Stage test temp roots are ever deleted; source trees, worktrees and git
state are never touched. Exit status 1 means budgets still fail after the pass (busy dirs).
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path

GIB = 1024**3
TEMP_ROOT_GLOBS = ("stage-*", "stg-*")
BUILD_TOOLS = ("cargo", "rustc", "rustdoc")


@dataclass
class BuildDir:
    path: Path
    owner: Path | None  # live worktree that builds into it; None for gate and stray dirs
    kind: str  # "worktree" | "gate" | "orphan" | "stray"
    size: int = 0
    busy: str | None = None


@dataclass
class Proc:
    pid: int
    tool: bool  # cargo / rustc / rustdoc
    cwd: str | None
    exe: str | None = None
    ppid: int = 0
    started: float = 0.0
    paths: list[str] = field(default_factory=list)


def log(message: str) -> None:
    print(message, flush=True)


def dir_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path, onerror=lambda error: None):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_blocks * 512
            except OSError:
                pass
    return total


def under(path: str | Path, root: Path) -> bool:
    try:
        Path(path).resolve().relative_to(root)
        return True
    except (ValueError, OSError):
        return False


def git_worktrees(repo: Path) -> list[Path]:
    out = subprocess.run(
        ["git", "-C", str(repo), "worktree", "list", "--porcelain"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [Path(line.split(" ", 1)[1]).resolve() for line in out.splitlines() if line.startswith("worktree ")]


def workspace_crates(repo: Path) -> set[str]:
    names = set()
    for manifest in repo.glob("crates/*/Cargo.toml"):
        with open(manifest, "rb") as handle:
            name = tomllib.load(handle).get("package", {}).get("name")
        if name:
            names.add(name)
    if not names:
        raise SystemExit(f"no workspace crates found under {repo}/crates; refusing to guess")
    return names


def is_cargo_build_dir(path: Path) -> bool:
    # Cargo writes CACHEDIR.TAG at the root of every build dir (cross-target dirs live inside).
    return path.is_dir() and (
        (path / "CACHEDIR.TAG").exists()
        or any((path / profile / ".fingerprint").is_dir() for profile in ("debug", "release"))
    )


def fingerprint_dirs(build_dir: Path) -> list[Path]:
    return [p for p in list(build_dir.glob("*/.fingerprint")) + list(build_dir.glob("*/*/.fingerprint")) if p.is_dir()]


def builds_crates(build_dir: Path, crates: set[str]) -> bool:
    for fingerprints in fingerprint_dirs(build_dir):
        for entry in os.scandir(fingerprints):
            name, _, digest = entry.name.rpartition("-")
            if name in crates and len(digest) == 16:
                return True
    return False


def last_build_time(build_dir: Path) -> float:
    times = [build_dir.stat().st_mtime]
    for fingerprints in fingerprint_dirs(build_dir):
        times.append(fingerprints.stat().st_mtime)
        deps = fingerprints.parent / "deps"
        if deps.is_dir():
            times.append(deps.stat().st_mtime)
    return max(times)


def discover(repo: Path, crates: set[str], temp_dirs: list[Path], stray_age_s: float) -> list[BuildDir]:
    worktrees = git_worktrees(repo)
    live = set(worktrees)
    found: dict[Path, BuildDir] = {}

    def add(path: Path, owner: Path | None, kind: str) -> None:
        found.setdefault(path.resolve(), BuildDir(path.resolve(), owner, kind))

    for wt in worktrees:
        for candidate in sorted(wt.glob("target*")):
            if is_cargo_build_dir(candidate):
                add(candidate, wt, "worktree")
    container = repo / ".worktrees"
    if container.is_dir():
        for entry in sorted(container.iterdir()):
            if entry.resolve() in live or not entry.is_dir() or entry.is_symlink():
                continue
            if is_cargo_build_dir(entry):
                add(entry, None, "gate")
                continue
            for candidate in sorted(entry.glob("*")):
                if not is_cargo_build_dir(candidate):
                    continue
                if candidate.name.startswith("target"):
                    add(candidate, None, "orphan")  # leftover of a removed worktree
                else:
                    add(candidate, None, "gate")
    now = time.time()
    for base in temp_dirs:
        if not base.is_dir():
            continue
        for candidate in sorted(base.iterdir()):
            try:
                if candidate.is_symlink() or candidate.lstat().st_uid != os.getuid():
                    continue
            except OSError:
                continue
            if (
                is_cargo_build_dir(candidate)
                and builds_crates(candidate, crates)
                and now - last_build_time(candidate) > stray_age_s
            ):
                add(candidate, None, "stray")
    return list(found.values())


def processes() -> list[Proc]:
    """Every live process readable by us, with the paths it runs from, works in or builds into."""
    procs = []
    with open("/proc/stat") as handle:
        boot = next(float(line.split()[1]) for line in handle if line.startswith("btime "))
    ticks = os.sysconf("SC_CLK_TCK")
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        pid = int(entry.name)
        proc = Proc(pid, False, None)
        try:
            with open(f"/proc/{pid}/stat") as handle:
                fields = handle.read().rsplit(")", 1)[1].split()
            proc.ppid, proc.started = int(fields[1]), boot + int(fields[19]) / ticks
        except (OSError, IndexError, ValueError):
            continue
        try:
            proc.exe = os.readlink(f"/proc/{pid}/exe")
            proc.paths.append(proc.exe.removesuffix(" (deleted)"))
            proc.tool = os.path.basename(proc.exe) in BUILD_TOOLS
        except OSError:
            pass
        try:
            proc.cwd = os.readlink(f"/proc/{pid}/cwd")
            proc.paths.append(proc.cwd)
        except OSError:
            pass
        try:
            with open(f"/proc/{pid}/environ", "rb") as handle:
                for item in handle.read().split(b"\0"):
                    if item.startswith(b"CARGO_TARGET_DIR="):
                        proc.paths.append(item.split(b"=", 1)[1].decode(errors="replace"))
        except OSError:
            pass
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as handle:
                args = handle.read().split(b"\0")
            proc.paths.extend(a.decode(errors="replace") for a in args if a.startswith(b"/"))
            proc.tool = proc.tool or (bool(args) and os.path.basename(args[0].decode(errors="replace")) in BUILD_TOOLS)
        except OSError:
            pass
        if proc.paths:
            procs.append(proc)
    return procs


def process_busy(build: BuildDir, procs: list[Proc]) -> str | None:
    for proc in procs:
        if any(under(path, build.path) for path in proc.paths):
            return f"pid {proc.pid} runs from, works in or builds into it"
        if build.owner and proc.tool and proc.cwd and under(proc.cwd, build.owner):
            return f"build tool pid {proc.pid} works in its worktree"
    return None


def reap_orphans(dirs: list[BuildDir], procs: list[Proc], min_age_s: float, dry_run: bool) -> list[int]:
    """SIGTERM abandoned Stage test processes that would otherwise pin a build dir forever.

    A process qualifies only if its executable lives in a Stage build dir and was deleted (the
    build moved on), it is older than min_age_s, and its parent is neither a build tool nor
    another process running from a Stage build dir (so it was re-parented after its test run
    died). Its descendants go with it, children first."""
    by_pid = {proc.pid: proc for proc in procs}
    in_build = {
        proc.pid
        for proc in procs
        if proc.exe and any(under(proc.exe.removesuffix(" (deleted)"), build.path) for build in dirs)
    }
    now = time.time()
    roots = []
    for pid in in_build:
        proc = by_pid[pid]
        parent = by_pid.get(proc.ppid)
        if (
            proc.exe.endswith(" (deleted)")
            and now - proc.started > min_age_s
            and proc.ppid not in in_build
            and not (parent and parent.tool)
        ):
            roots.append(pid)
    reaped = []
    for root in roots:
        tree, frontier = [], [root]
        while frontier:
            pid = frontier.pop()
            tree.append(pid)
            frontier.extend(proc.pid for proc in procs if proc.ppid == pid)
        for pid in reversed(tree):
            log(f"orphaned test process stopped: pid {pid} {by_pid[pid].exe if pid in by_pid else ''}")
            if not dry_run:
                try:
                    os.kill(pid, 15)
                except ProcessLookupError:
                    pass
            reaped.append(pid)
    return reaped


def cargo_locks(build_dir: Path) -> list[Path]:
    return sorted(build_dir.glob("*/.cargo-lock")) + sorted(build_dir.glob("*/*/.cargo-lock"))


def claim(build: BuildDir, stack: ExitStack) -> str | None:
    """Take every cargo build lock without blocking, then re-check processes under the locks.

    Returns a busy reason, or None when the dir is idle and now locked against new builds."""
    for lock in cargo_locks(build.path):
        try:
            handle = stack.enter_context(open(lock, "a+b"))
        except OSError as error:
            return f"cannot open {lock}: {error}"
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return f"cargo holds {lock.relative_to(build.path)}"
    return process_busy(build, processes())


def prune_stale(build_dir: Path, stale_hours: float, dry_run: bool) -> int:
    """Remove incremental caches and dependency artifacts untouched for stale_hours."""
    cutoff = time.time() - stale_hours * 3600
    freed = 0
    for incremental in build_dir.glob("**/incremental"):
        if incremental.is_dir() and incremental.parent.name in ("debug", "release"):
            freed += dir_size(incremental)
            if not dry_run:
                shutil.rmtree(incremental, ignore_errors=True)
    for deps in build_dir.glob("**/deps"):
        if not deps.is_dir() or deps.parent.name not in ("debug", "release"):
            continue
        for entry in os.scandir(deps):
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if info.st_mtime >= cutoff:
                continue
            freed += info.st_blocks * 512
            if dry_run:
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    shutil.rmtree(entry.path, ignore_errors=True)
                else:
                    os.unlink(entry.path)
            except OSError:
                pass
    return freed


def wipe(build_dir: Path, dry_run: bool) -> None:
    """Empty a build dir but keep the lock files we hold (and their directories)."""
    if dry_run:
        return
    locks = {lock.resolve() for lock in cargo_locks(build_dir)}

    def clear(directory: Path) -> None:
        for entry in directory.iterdir():
            if entry.resolve() in locks:
                continue
            if entry.is_dir() and not entry.is_symlink():
                if any(under(lock, entry.resolve()) for lock in locks):
                    clear(entry)
                else:
                    remove_tree(entry)  # handles evidence that tests sealed read-only
            else:
                entry.unlink(missing_ok=True)

    clear(build_dir)


def remove_tree(root: Path) -> bool:
    """Delete a tree we own; Stage tests seal evidence read-only, so restore directory
    permissions top-down first. Returns whether the tree is really gone."""
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    for dirpath, dirnames, _ in os.walk(root):
        for name in dirnames:
            path = os.path.join(dirpath, name)
            if not os.path.islink(path):
                try:
                    os.chmod(path, 0o700)
                except OSError:
                    pass
    errors = []
    shutil.rmtree(root, onexc=lambda _fn, path, error: errors.append(f"{path}: {error}"))
    if root.exists() or root.is_symlink():
        log(f"ERROR: could not remove {root}: {errors[:3]}")
        return False
    return True


def free_bytes(path: Path) -> int:
    stat = os.statvfs(path)
    return stat.f_bavail * stat.f_frsize


def prune_temp_roots(temp_dirs: list[Path], max_age_minutes: float, dry_run: bool) -> int:
    cutoff = time.time() - max_age_minutes * 60
    procs = processes()
    freed = 0
    for base in temp_dirs:
        for pattern in TEMP_ROOT_GLOBS:
            for root in sorted(base.glob(pattern)):
                try:
                    info = root.lstat()
                except OSError:
                    continue
                if not root.is_dir() or root.is_symlink() or info.st_uid != os.getuid():
                    continue
                if info.st_mtime > cutoff or is_cargo_build_dir(root):
                    continue
                if any(under(path, root.resolve()) for proc in procs for path in proc.paths):
                    continue
                size = dir_size(root)
                if not dry_run and not remove_tree(root):
                    continue
                freed += size
                log(f"temp root removed: {root} ({size / GIB:.2f}G)")
    return freed


def default_temp_dirs() -> list[Path]:
    dirs = []
    for candidate in (Path(tempfile.gettempdir()), Path("/tmp")):
        if candidate.resolve() not in dirs:
            dirs.append(candidate.resolve())
    return dirs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--dir-cap", type=float, default=16.0, help="GiB per build dir")
    parser.add_argument("--total-cap", type=float, default=60.0, help="GiB for all build dirs")
    parser.add_argument("--min-free", type=float, default=30.0, help="GiB of free disk to keep")
    parser.add_argument("--stale-hours", type=float, default=2.0)
    parser.add_argument("--temp-max-age", type=float, default=60.0, help="minutes, temp roots and stray dirs")
    parser.add_argument("--min-free-temp", type=float, default=3.0, help="GiB free to keep in each temp dir")
    parser.add_argument("--temp-pressure-age", type=float, default=5.0, help="minutes, temp root age under pressure")
    parser.add_argument("--process-max-age", type=float, default=60.0, help="minutes, abandoned test processes")
    parser.add_argument("--temp-dir", type=Path, action="append", help="default: $TMPDIR and /tmp")
    parser.add_argument("--state", type=Path, default=Path.home() / ".local/state/stage-target-guard/last.json")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    repo = args.repo.resolve()
    temp_dirs = [d.resolve() for d in args.temp_dir] if args.temp_dir else default_temp_dirs()
    report: dict = {"started": time.time(), "dry_run": args.dry_run, "actions": [], "busy": []}
    dirs = discover(repo, workspace_crates(repo), temp_dirs, args.temp_max_age * 60)
    report["reaped"] = reap_orphans(dirs, processes(), args.process_max_age * 60, args.dry_run)
    procs = [p for p in processes() if args.dry_run or p.pid not in report["reaped"]]
    for build in dirs:
        build.size = dir_size(build.path)
        build.busy = process_busy(build, procs)

    def over(build: BuildDir) -> bool:
        return (
            build.size > args.dir_cap * GIB
            or sum(b.size for b in dirs) > args.total_cap * GIB
            or free_bytes(repo) < args.min_free * GIB
        )

    def act(build: BuildDir, action: str, freed: int) -> None:
        log(f"{action}: {build.path} (freed {freed / GIB:.2f}G)")
        report["actions"].append({"dir": str(build.path), "kind": build.kind, "action": action, "freed": freed})

    # Pass 1: remove orphan/stray dirs; prune stale artifacts of idle dirs that are over budget.
    for build in sorted(dirs, key=lambda b: b.size, reverse=True):
        if build.busy or not (build.kind in ("orphan", "stray") or over(build)):
            continue
        with ExitStack() as stack:
            build.busy = claim(build, stack)
            if build.busy:
                continue
            if build.kind in ("orphan", "stray"):
                if not args.dry_run:
                    stack.close()  # release locks before deleting the lock files themselves
                    if not remove_tree(build.path):
                        build.busy = "removal failed"
                        continue
                act(build, f"{build.kind} removed", build.size)
                build.size = 0
                continue
            planned = prune_stale(build.path, args.stale_hours, args.dry_run)
            before, build.size = build.size, (build.size - planned if args.dry_run else dir_size(build.path))
            if before > build.size:
                act(build, "stale artifacts pruned", before - build.size)

    # Pass 2: wipe whole idle dirs, largest first, until every budget holds.
    for build in sorted(dirs, key=lambda b: b.size, reverse=True):
        if build.busy or build.size == 0 or not over(build):
            continue
        with ExitStack() as stack:
            build.busy = claim(build, stack)
            if build.busy:
                continue
            before = build.size
            wipe(build.path, args.dry_run)
            build.size = 0 if args.dry_run else dir_size(build.path)
            act(build, "wiped", before - build.size)
            if build.size > 1024**2:
                log(f"ERROR: {build.path} still holds {build.size / GIB:.2f}G after wipe")

    report["temp_freed"] = prune_temp_roots(temp_dirs, args.temp_max_age, args.dry_run)
    # Temp dirs are often a small RAM-backed tmpfs; under pressure, reclaim unreferenced roots sooner.
    temp_low = [d for d in temp_dirs if d.is_dir() and free_bytes(d) < args.min_free_temp * GIB]
    if temp_low:
        log(f"temp space low on {', '.join(map(str, temp_low))}; pruning roots older than {args.temp_pressure_age} min")
        report["temp_freed"] += prune_temp_roots(temp_low, args.temp_pressure_age, args.dry_run)
    report["temp_free_after"] = {str(d): free_bytes(d) for d in temp_dirs if d.is_dir()}
    temp_still_low = [d for d, free in report["temp_free_after"].items() if free < args.min_free_temp * GIB]
    report["busy"] = [{"dir": str(b.path), "reason": b.busy, "size": b.size} for b in dirs if b.busy]
    report["dirs"] = [{"dir": str(b.path), "kind": b.kind, "size": b.size, "busy": b.busy} for b in dirs]
    report["total_after"] = sum(b.size for b in dirs)
    report["free_after"] = free_bytes(repo)
    over_budget = (
        report["free_after"] < args.min_free * GIB or report["total_after"] > args.total_cap * GIB or bool(temp_still_low)
    )
    report["over_budget_after"] = over_budget
    temp_free = ", ".join(f"{d} {free / GIB:.1f}G" for d, free in report["temp_free_after"].items())
    log(
        f"build output {report['total_after'] / GIB:.1f}G across {len(dirs)} dirs; "
        f"free {report['free_after'] / GIB:.1f}G; temp free {temp_free}; busy {len(report['busy'])}"
        + ("; STILL OVER BUDGET (remaining dirs or temp roots are in use)" if over_budget else "")
    )
    if not args.dry_run:
        args.state.parent.mkdir(parents=True, exist_ok=True)
        tmp = args.state.with_suffix(".tmp")
        tmp.write_text(json.dumps(report, indent=2))
        os.replace(tmp, args.state)
    return 1 if over_budget else 0


if __name__ == "__main__":
    sys.exit(main())
