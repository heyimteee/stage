#!/bin/sh
# Glance Lab twin runner. Runs as glance-stage only (launchd agent, WatchPaths on the jobs folder).
# Job contract: the console account writes <id>.job (atomically, via rename). The runner moves it
# to results/<id>.sh, runs it with /bin/sh under a 300 s timeout, writes stdout+stderr to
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
    ( cd "$HOME" && /usr/bin/timeout -k 10 300 /bin/sh "$R/$id.sh" ) > "$R/$id.out" 2>&1 < /dev/null
    echo $? > "$R/$id.rc.tmp" && mv "$R/$id.rc.tmp" "$R/$id.rc"
  done
done
