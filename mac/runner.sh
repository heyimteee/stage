#!/bin/sh
# Glance Lab twin runner. Runs as glance-stage only (launchd agent, WatchPaths on the jobs folder).
# Job contract: the console account writes <id>.job (atomically, via rename). The runner moves it
# to results/<id>.sh, runs it with /bin/sh under its own timeout (header line, default 300 s), writes stdout+stderr to
# results/<id>.out and finally results/<id>.rc (exit code) as the completion marker.
[ "$(id -un)" = "glance-stage" ] || exit 64
J=/Users/Shared/glance-lab/jobs
R=/Users/Shared/glance-lab/results
umask 027
while :; do
  set -- "$J"/*.job
  [ -e "$1" ] || exit 0
  for f in "$@"; do
    id=$(basename "$f" .job)
    mv "$f" "$R/$id.sh" 2>/dev/null || continue
    # Per-job timeout from a "# stage-timeout=SECONDS" header line (default 300, max 6 h).
    t=$(sed -n 's/^# stage-timeout=\([0-9][0-9]*\)$/\1/p' "$R/$id.sh" | head -1)
    case "$t" in ''|*[!0-9]*) t=300;; esac
    [ "$t" -gt 21600 ] && t=21600
    ( cd "$HOME" && /usr/bin/timeout -k 10 "$t" /bin/sh "$R/$id.sh" ) > "$R/$id.out" 2>&1 < /dev/null
    echo $? > "$R/$id.rc.tmp" && mv "$R/$id.rc.tmp" "$R/$id.rc"
  done
done
