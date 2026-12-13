#!/bin/sh
# Glance Lab / Stage runner. Runs as the stage account only (launchd agent, WatchPaths on the jobs
# folder, ProcessType Interactive).
# Job contract: the console account writes <id>.job (atomically, via rename). The runner moves it
# to results/<id>.sh and starts it in the background under its own timeout ("# stage-timeout=N"
# header, default 300 s, max 6 h), so a long job (a full gate) never blocks a short one (a status
# read). Output goes to results/<id>.out; results/<id>.rc (exit code) is written last as the
# completion marker. Exclusive use of the GUI session is enforced by the tools themselves (the
# virtual-session lock refuses a second session), not by serialising every job here.
[ "$(id -un)" = "glance-stage" ] || exit 64
J=/Users/Shared/glance-lab/jobs
R=/Users/Shared/glance-lab/results
umask 027
run_job() {
    id=$1
    t=$(sed -n 's/^# stage-timeout=\([0-9][0-9]*\)$/\1/p' "$R/$id.sh" | head -1)
    case "$t" in ''|*[!0-9]*) t=300;; esac
    [ "$t" -gt 21600 ] && t=21600
    # caffeinate -i: the Mac must not idle-sleep under a running job (the console user may be away
    # and their display asleep). Never -d: a display assertion would keep the console display on.
    ( cd "$HOME" && /usr/bin/caffeinate -i /usr/bin/timeout -k 10 "$t" /bin/sh "$R/$id.sh" ) > "$R/$id.out" 2>&1 < /dev/null
    echo $? > "$R/$id.rc.tmp" && mv "$R/$id.rc.tmp" "$R/$id.rc"
}
# Keep picking up new jobs while earlier ones run (launchd starts only one runner instance, and
# it will not start another while this one is alive); exit when nothing is queued or running.
while :; do
    set -- "$J"/*.job
    if [ -e "$1" ]; then
        for f in "$@"; do
            id=$(basename "$f" .job)
            mv "$f" "$R/$id.sh" 2>/dev/null || continue
            run_job "$id" &
        done
    fi
    [ -n "$(jobs -p)" ] || { set -- "$J"/*.job; [ -e "$1" ] || break; }
    sleep 1
done
