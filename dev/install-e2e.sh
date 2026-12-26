#!/usr/bin/env bash
# Real-root end-to-end test of stage-install on an EPHEMERAL macOS CI runner.
#
# Usage: dev/install-e2e.sh <release-bin-dir> <work-dir>
#   <release-bin-dir>  holds the release-built stage-install and stage-helper
#   <work-dir>         scratch directory; logs land in <work-dir>/logs (uploaded by CI)
#
# This script modifies the machine as root (system account, /Library, sudoers, launchd), so it
# refuses to run anywhere but a GitHub-hosted macOS runner. GitHub-hosted runners have passwordless sudo
# and are discarded after the job.
#
# Known limit: the runner user already has blanket NOPASSWD sudo, so `sudo -n` succeeding does
# not by itself prove the installed drop-in grants it. The drop-in is proven by `visudo -cf`, by
# its exact content check inside `status`, and by the owner/mode checks below.
set -euo pipefail

if [ "${CI:-}" != "true" ] || [ "${RUNNER_OS:-}" != "macOS" ] \
  || [ "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]; then
  echo "install-e2e: refusing to run: needs CI=true, RUNNER_OS=macOS and RUNNER_ENVIRONMENT=github-hosted (it modifies the machine as root and runs rm -rf cleanup; self-hosted runners set CI and RUNNER_OS too)" >&2
  exit 64
fi
if [ "$#" -ne 2 ]; then
  echo "usage: $0 <release-bin-dir> <work-dir>" >&2
  exit 64
fi
for tool in jq openssl security codesign dscl visudo launchctl shasum; do
  command -v "$tool" >/dev/null || { echo "install-e2e: missing tool: $tool" >&2; exit 69; }
done

SRC_BIN=$(cd "$1" && pwd)
mkdir -p "$2"
WORK=$(cd "$2" && pwd)
LOGS="$WORK/logs"
BIN="$WORK/bin"
mkdir -p "$LOGS" "$BIN"

OWNER=$(id -un)
OWNER_UID=$(id -u)
STAGE_ACCOUNT=stagee2e
STAGE_UID=590
LABEL=io.stage.helper
INSTALLED_DIR=/Library/PrivilegedHelperTools/io.stage
INSTALLER="$INSTALLED_DIR/stage-install"
SIGNING_CN="Stage E2E Signing"
KEYCHAIN="$WORK/stage-e2e.keychain-db"
# The documented bootstrap location; the installer's --plan prints the steps that populate it.
CONFIG_SCRATCH="$WORK/install-config.json"
CONFIG_ROOT="/Library/Application Support/Stage/bootstrap/install-config.json"

log() { printf '== %s\n' "$*" | tee -a "$LOGS/steps.log"; }
fail() { printf 'install-e2e FAIL: %s\n' "$*" | tee -a "$LOGS/steps.log" >&2; exit 1; }

# Run a command, appending its combined output to the step log; the exit status is preserved.
run() {
  log "run: $*"
  "$@" 2>&1 | tee -a "$LOGS/steps.log"
  return "${PIPESTATUS[0]}"
}

collect_diagnostics() {
  {
    echo "--- id"; id
    echo "--- installed tree"; ls -leO "$INSTALLED_DIR" /Library/LaunchDaemons/$LABEL.plist \
      /private/etc/sudoers.d 2>&1 || true
    echo "--- launchctl print"; sudo launchctl print "system/$LABEL" 2>&1 || true
    echo "--- sudoers drop-in"; sudo cat /private/etc/sudoers.d/stage-install 2>&1 || true
  } >"$LOGS/diagnostics.txt" 2>&1
}

cleanup() {
  status=$?
  set +e
  collect_diagnostics
  if [ -e "$INSTALLER" ]; then
    sudo -n "$INSTALLER" uninstall-helper >>"$LOGS/cleanup.log" 2>&1
  fi
  sudo launchctl bootout "system/$LABEL" >>"$LOGS/cleanup.log" 2>&1
  sudo dscl . -delete "/Users/$STAGE_ACCOUNT" >>"$LOGS/cleanup.log" 2>&1
  sudo rm -rf "/Library/Application Support/Stage" "$INSTALLED_DIR" >>"$LOGS/cleanup.log" 2>&1
  security delete-keychain "$KEYCHAIN" >>"$LOGS/cleanup.log" 2>&1
  exit "$status"
}
trap cleanup EXIT

# ---------------------------------------------------------------- signing identity
create_identity() {
  log "creating throwaway keychain and self-signed code-signing identity"
  local pw p12pw
  pw=$(openssl rand -hex 16)
  p12pw=$(openssl rand -hex 16)
  cat >"$WORK/openssl.cnf" <<CNF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = $SIGNING_CN
[ext]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
CNF
  # /usr/bin/openssl (LibreSSL) writes a PKCS#12 the macOS keychain accepts.
  /usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 2 -config "$WORK/openssl.cnf" \
    -keyout "$WORK/key.pem" -out "$WORK/cert.pem" >/dev/null 2>&1
  /usr/bin/openssl pkcs12 -export -inkey "$WORK/key.pem" -in "$WORK/cert.pem" \
    -name "$SIGNING_CN" -out "$WORK/identity.p12" -passout "pass:$p12pw"
  security create-keychain -p "$pw" "$KEYCHAIN"
  security set-keychain-settings -lut 7200 "$KEYCHAIN"
  security unlock-keychain -p "$pw" "$KEYCHAIN"
  security import "$WORK/identity.p12" -k "$KEYCHAIN" -P "$p12pw" -T /usr/bin/codesign
  security set-key-partition-list -S apple-tool:,apple: -s -k "$pw" "$KEYCHAIN" >/dev/null
  # shellcheck disable=SC2046
  security list-keychains -d user -s "$KEYCHAIN" $(security list-keychains -d user | tr -d '"')
  LEAF_SHA1=$(/usr/bin/openssl x509 -in "$WORK/cert.pem" -noout -fingerprint -sha1 \
    | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f')
  LEAF_SHA256=$(/usr/bin/openssl x509 -in "$WORK/cert.pem" -outform der | shasum -a 256 | cut -d' ' -f1)
  [ "${#LEAF_SHA1}" -eq 40 ] && [ "${#LEAF_SHA256}" -eq 64 ] || fail "could not fingerprint the signing certificate"
}

sign_binaries() {
  local name
  for name in stage-install stage-helper; do
    cp "$SRC_BIN/$name" "$BIN/$name"
    chmod 0755 "$BIN/$name"
    run codesign --force --sign "$LEAF_SHA1" --keychain "$KEYCHAIN" \
      --identifier "$name" --options runtime "$BIN/$name"
    run codesign --verify --strict "$BIN/$name"
  done
}

# ---------------------------------------------------------------- stage account
create_stage_account() {
  log "creating throwaway non-admin stage account $STAGE_ACCOUNT (uid $STAGE_UID)"
  if dscl . -read "/Users/$STAGE_ACCOUNT" >/dev/null 2>&1; then
    fail "account $STAGE_ACCOUNT already exists on this runner"
  fi
  if dscl . -search /Users UniqueID "$STAGE_UID" | grep -q .; then
    fail "uid $STAGE_UID already in use on this runner"
  fi
  sudo dscl . -create "/Users/$STAGE_ACCOUNT"
  sudo dscl . -create "/Users/$STAGE_ACCOUNT" UserShell /usr/bin/false
  sudo dscl . -create "/Users/$STAGE_ACCOUNT" RealName "Stage E2E"
  sudo dscl . -create "/Users/$STAGE_ACCOUNT" UniqueID "$STAGE_UID"
  sudo dscl . -create "/Users/$STAGE_ACCOUNT" PrimaryGroupID 20
  sudo dscl . -create "/Users/$STAGE_ACCOUNT" NFSHomeDirectory /var/empty
  id "$STAGE_ACCOUNT" | tee -a "$LOGS/steps.log"
}

write_config() {
  jq -n \
    --arg owner "$OWNER" --argjson owner_uid "$OWNER_UID" \
    --arg helper_source "$BIN/stage-helper" \
    --arg stage_account "$STAGE_ACCOUNT" --argjson stage_uid "$STAGE_UID" \
    --arg label "$LABEL" --arg dir "$INSTALLED_DIR" \
    --arg cn "$SIGNING_CN" --arg sha256 "$LEAF_SHA256" \
    --arg requirement "certificate leaf = H\"$LEAF_SHA1\"" \
    '{
      schema_version: 1,
      owner: $owner,
      owner_uid: $owner_uid,
      installer_path: ($dir + "/stage-install"),
      helper_source: $helper_source,
      helper_dest: ($dir + "/stage-helper"),
      helper_label: $label,
      helper_plist_path: ("/Library/LaunchDaemons/" + $label + ".plist"),
      helper_socket_path: ($dir + "/helper.sock"),
      helper_state_dir: "/Library/Application Support/Stage/helper",
      stage_account: $stage_account,
      stage_uid: $stage_uid,
      sudoers_path: "/private/etc/sudoers.d/stage-install",
      trust_anchor_path: ($dir + "/trust.json"),
      identity: { name: $cn, certificate_sha256: $sha256, designated_requirement: $requirement },
      installer_identifier: "stage-install",
      helper_identifier: "stage-helper"
    }' >"$CONFIG_SCRATCH"
}

# ---------------------------------------------------------------- one install/uninstall cycle
plan_json() { "$BIN/stage-install" --json --config "$1" --plan install-helper; }

would_fail_ids() { jq -r '.result.checks[] | select(.ok | not) | .id' <<<"$1"; }

expect_mode() { # path owner group mode(octal, any width)
  local actual want
  actual=$(stat -f '%Su:%Sg %Lp' "$1")
  want=$(printf '%s:%s %o' "$2" "$3" "$((8#$4))")
  [ "$actual" = "$want" ] || fail "$1 is '$actual', expected '$want'"
}

verify_installed_layout() {
  local plan=$1 count path owner group mode
  count=$(jq '.result.files | length' <<<"$plan")
  [ "$count" -gt 0 ] || fail "plan lists no files"
  while IFS=$'\t' read -r path owner group mode; do
    [ -f "$path" ] || fail "missing installed file $path"
    [ ! -L "$path" ] || fail "$path is a symlink"
    expect_mode "$path" "$owner" "$group" "$mode"
    log "ok $path $owner:$group $mode"
  done < <(jq -r '.result.files[] | [.path, .owner, .group, .mode] | @tsv' <<<"$plan")
  expect_mode "/Library/Application Support/Stage/helper" root wheel 0700
  run sudo visudo -cf /private/etc/sudoers.d/stage-install
  run sudo launchctl print "system/$LABEL"
}

verify_absent() {
  local plan=$1 path
  while IFS= read -r path; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || fail "$path still present after uninstall"
  done < <(jq -r '.result.files[].path' <<<"$plan")
  [ ! -e "$INSTALLED_DIR/helper.sock" ] || fail "helper socket still present after uninstall"
  if sudo launchctl print "system/$LABEL" >/dev/null 2>&1; then
    fail "launchd label $LABEL still loaded after uninstall"
  fi
  log "ok: everything is absent"
}

cycle() {
  local n=$1 plan fails count i arg status_out
  local -a argv
  log "=== bootstrap cycle $n ==="
  plan=$(plan_json "$CONFIG_SCRATCH")
  echo "$plan" >"$LOGS/plan-scratch-$n.json"
  fails=$(would_fail_ids "$plan")
  # An owner-owned config is exactly what --plan must reject, with the copy steps.
  grep -qx config-file <<<"$fails" || fail "plan accepted the owner-owned config (would-fail: ${fails:-none})"
  [ "$(jq '.result.prerequisite_commands | length' <<<"$plan")" -gt 0 ] || fail "plan printed no copy steps"
  count=$(jq '.result.prerequisite_argv | length' <<<"$plan")
  [ "$count" -gt 0 ] || fail "plan printed no copy argv"
  for ((i = 0; i < count; i++)); do
    argv=()
    while IFS= read -r -d '' arg; do argv+=("$arg"); done \
      < <(jq -j --argjson i "$i" '.result.prerequisite_argv[$i][] | ., "\u0000"' <<<"$plan")
    run "${argv[@]}" || fail "prerequisite failed: ${argv[*]}"
  done

  plan=$(plan_json "$CONFIG_ROOT")
  echo "$plan" >"$LOGS/plan-root-$n.json"
  fails=$(would_fail_ids "$plan")
  [ -z "$fails" ] || fail "plan with the root-owned config still has would-fail checks: $fails"
  log "plan reports no would-fail checks"

  run sudo "$BIN/stage-install" --config "$CONFIG_ROOT" install-helper
  verify_installed_layout "$plan"

  # The scoped NOPASSWD verbs, exactly as the drop-in grants them (no extra arguments).
  status_out=$(sudo -n "$INSTALLER" status 2>&1) || fail "status failed: $status_out"
  printf '%s\n' "$status_out" | tee -a "$LOGS/steps.log"
  grep -q '^ok check-helper-serving' <<<"$status_out" \
    || fail "status did not report an authenticated helper-channel ping"
  ! grep -q '^FAIL' <<<"$status_out" || fail "status reported a failed check"

  run sudo -n "$INSTALLER" uninstall-helper
  verify_absent "$plan"
}

create_identity
sign_binaries
create_stage_account
write_config
cycle 1
cycle 2
log "install-e2e passed: bootstrap, status, uninstall and a repeat bootstrap on the clean machine"
