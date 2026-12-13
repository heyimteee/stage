#!/bin/sh
# One-time bootstrap, typed once into Terminal inside the glance-stage background session.
set -e
[ "$(id -un)" = "glance-stage" ] || { echo "refusing: not glance-stage"; exit 64; }
L=dev.glance.lab.twin-runner
mkdir -p "$HOME/Library/glance-lab" "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
cp /Users/Shared/glance-lab/apps/runner.sh "$HOME/Library/glance-lab/runner.sh"
chmod 700 "$HOME/Library/glance-lab/runner.sh"
cat > "$HOME/Library/LaunchAgents/$L.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$L</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>$HOME/Library/glance-lab/runner.sh</string></array>
<key>WatchPaths</key><array><string>/Users/Shared/glance-lab/jobs</string></array>
<key>ThrottleInterval</key><integer>1</integer>
<key>ProcessType</key><string>Interactive</string>
<key>StandardErrorPath</key><string>$HOME/Library/Logs/glance-lab-runner.log</string>
<key>StandardOutPath</key><string>$HOME/Library/Logs/glance-lab-runner.log</string>
</dict></plist>
PL
launchctl bootout "gui/$(id -u)/$L" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/$L.plist"
date > /Users/Shared/glance-lab/results/bootstrap.ok
echo BOOTSTRAP-OK
