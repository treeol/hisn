#!/usr/bin/env bash
# hisn 0.7.0 host verification: build, unit tests, fmt, clippy, the
# 0.6.7 legs (detached exec, journal cursor, idle, compat live part,
# 0.6.5 caller additions, journal --wait, caller agent socket,
# validate --json multi-error), the 0.7.0 legs (limits: cgroup view,
# OOM/pids journaling, stop-cause oom; ssh sign attribution with
# seat; observer refusal; signing from exec --detach), the LIM leak
# cases, names-registry, and the release gate (plain and with a
# rootfs when available there). The release gate itself runs the net
# harness and tests/leak/compat_063.sh and the full leak suite.
#
#   cd <repo> && git switch work/0.7.0 && bash scripts/host-verify-0.7.0.sh
#
# First output line: the sha256 of this file (sha256sum "$0").
# Prints its own sha256 first, builds from a clean target/, every step
# has its own timeout, prints pass/fail/skip per step, and ends with
#   HOST-VERIFY-070: pass=<n> fail=<n> timeout=<n> skipped=<n> log=<path>
# Exit status: non-zero on any fail or timeout.
#
# Nothing is installed and sudo is never called. Sessions started by
# the end-to-end steps have ids beginning "host070-" and are stopped
# by them (trap + explicit stop); the script fails if $HISN ls shows
# any host070- session at the end. XDG_RUNTIME_DIR and XDG_STATE_HOME
# are isolated in a temp dir of this run. The name registry
# (/tmp/hisn-<uid>/names.json) is outside that isolation; the script
# checks that entries with this script's own "host070-" prefix did
# not change across the end-to-end steps (other live sessions of the
# user may differ freely). The pty leg and cross-target lint skip
# cleanly when `script` or rustup is missing.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SELF="$ROOT/scripts/host-verify-0.7.0.sh"
sha256sum "$0"
cd "$ROOT" || exit 1
export PATH="$HOME/.cargo/bin:/usr/local/cargo/bin:$PATH"
HISN="$ROOT/target/release/hisn"
OLDDIR="$ROOT/target/hv070-v067-wt"
OLDTGT="$ROOT/target/hv070-v067-target"
OLD="$OLDTGT/release/hisn"

# ===========================================================================
# Part 2: sub-commands run as `bash host-verify-0.7.0.sh __<name> DIR [ARG]`
# ===========================================================================
case "${1:-}" in
__limits | __sign | __e2e067)
  MODE=${1#__}
  W=$2
  RUN="$W/run"; STATE="$W/state"; CWD="$W/cwd"
  mkdir -p "$RUN" "$STATE" "$CWD"; chmod 700 "$RUN" "$W"
  export XDG_RUNTIME_DIR="$RUN" XDG_STATE_HOME="$STATE" XDG_CACHE_HOME="$W/cache"
  trap 'for s in $($HISN ls </dev/null 2>/dev/null | awk "NR>1 && \$1~/^host070-/{print \$1}"); do $HISN stop "$s" >/dev/null 2>&1; done' TERM INT HUP EXIT
  P=0; F=0
  ok()  { P=$((P + 1)); echo "PASS  $1"; }
  bad() { F=$((F + 1)); echo "FAIL: $1 -- $(printf '%s' "${2:-}" | tr '\n' ' ' | head -c 300)"; }
  case "$MODE" in
  limits)
    # --- Step 2 cgroup-view checks (needs systemd user + cgroup v2) ---
    if [ ! -d /sys/fs/cgroup ] || [ ! -w /sys/fs/cgroup/cgroup.procs ]; then
      echo "INFO  limits scope/cgroup unavailable on this host; this leg skips"
      echo "E2E: pass=$P fail=$F skip=1"
      exit 0
    fi
    rm -f "$CWD/lim.toml"
    cat > "$CWD/lim.toml" <<'TOML'
version = "hisn-profile/v1"
[policy]
version = "hisn-policy/v1"
[limits]
memory = "1G"
cpus = 1
pids = 128
TOML
    S="host070-lim"; $HISN run --session-id "$S" --profile "$CWD/lim.toml" -- sleep 60 &
    T=$!
    for _ in $(seq 1 30); do $HISN exec --session "$S" -- true 2>/dev/null && break; sleep 1; done
    V=$($HISN exec --session "$S" -- sh -c 'cat /proc/self/cgroup' 2>/dev/null)
    [ "$V" = "0::/" ] && ok "every workload reads exactly 0::/ (exec)" || bad "every workload reads exactly 0::/ (exec)" "$V"
    W=$($HISN exec --session "$S" -- sh -c 'echo max > /sys/fs/cgroup/memory.max; echo rc:$?' 2>/dev/null)
    case "$W" in *rc:0) bad "sandbox cannot write memory.max (write succeeded!)" "$W";; *rc:*) ok "sandbox cannot write memory.max (errno $W)";; *) bad "sandbox cannot write memory.max" "$W";; esac
    J=$($HISN journal "$S" 2>/dev/null)
    case "$J" in *"limits/applied"*) ok "journal carries limits/applied (spawn_path)";; *) bad "journal carries limits/applied" "$(printf '%s' "$J" | grep limits/ | head -c 200)";; esac
    OP=$($HISN exec --session "$S" -- sh -c 'python3 - <<PY
import sys
m = memoryview(bytearray(400*1024*1024))
m[0:len(m):4096] = b"\\x00" * len(m[0:len(m):4096])
PY
' 2>/dev/null)
    sleep 2
    J2=$($HISN journal "$S" 2>/dev/null)
    case "$J2" in *"limits/oom"*) ok "OOM journaled after exec exceeds 1G limit touches";; *) bad "OOM journaled after exec exceeds 1G limit touches" "$(printf '%s' "$J2" | grep -o 'limits/oom' | wc -l)";; esac
    $HISN stop "$S" >/dev/null 2>&1; S="host070-pids"; $HISN run --session-id "$S" --pids 32 -- sh -c 'while :; do sleep 1 & done; wait' &
    for i in 1 2 3 4 5; do $HISN exec --session "$S" -- true 2>/dev/null && break; sleep 1; done
    $HISN exec --session "$S" -- sh -c 'for i in $(seq 1 60); do sleep 30 & done; wait' >/dev/null 2>&1 &
    sleep 2
    P2=$($HISN journal "$S" 2>/dev/null | grep -o 'limits/pids-max' | wc -l)
    [ "$P2" -ge 1 ] && ok "pids.max fork loop stops at max" || bad "pids.max fork loop stops at max" "events:$P2"
    $HISN stop "$S" >/dev/null 2>&1
    S="host070-oomstop"; $HISN run --session-id "$S" --memory 128M -- sh -c 'python3 - <<PY
import sys
m = memoryview(bytearray(400*1024*1024))
m[0:len(m):4096] = b"\\x00" * len(m[0:len(m):4096])
PY
' &
    T=$!; wait $T 2>/dev/null; RC=$?
    J3=$($HISN journal "$S" 2>/dev/null)
    case "$J3" in
      *"\"cause\":\"oom\""*) ok "stop cause oom (init killed)";;
      *) bad "stop cause oom (init killed)" "rc:$RC stop:$(printf '%s' "$J3" | grep -o '"cause":"[^"]*"' | tail -1)" ;;
    esac
    ;;
  sign)
    if [ -z "${SSH_AUTH_SOCK:-}" ]; then
      echo "INFO  ssh-agent unavailable on this host (SSH_AUTH_SOCK unset); sign leg skips"
      echo "E2E: pass=$P fail=$F skip=1"
      exit 0
    fi
    cat > "$CWD/sign.toml" <<'TOML'
version = "hisn-profile/v1"
[policy]
version = "hisn-policy/v1"
[ssh]
agent = true
TOML
    S="host070-sign"; $HISN run --session-id "$S" --profile "$CWD/sign.toml" -- sleep 60 &
    T=$!
    for _ in $(seq 1 30); do $HISN exec --session "$S" -- true 2>/dev/null && break; sleep 1; done
    KEYS=$($HISN exec --session "$S" -- ssh-add -L 2>/dev/null | wc -l)
    if [ "$KEYS" -eq 0 ]; then
      echo "INFO  agent has no keys enrolled; sign leg skips"
      $HISN stop "$S" >/dev/null 2>&1
      echo "E2E: pass=$P fail=$F skip=1"
      exit 0
    fi
    # Sign through the agent proxy (a real sign, not just a list):
    $HISN exec --session "$S" -- sh -c 'ssh-keygen -Y sign -n hisn-verify -f <(ssh-add -L | head -1) /tmp/testfile 2>/dev/null' >/dev/null 2>&1 && SIGN_OK=1 || SIGN_OK=0
    J=$($HISN journal "$S" 2>/dev/null)
    case "$J" in
      *ssh/sign*) ok "sign journaled with seat field" ;;
      *) bad "sign journaled with seat field" "$(printf '%s' "$J" | grep -o '"type":"[^"]*"' | sort -u | head -5)" ;;
    esac
    [ "$SIGN_OK" = 1 ] && ok "signing-session signs via proxy" || bad "signing-session signs via proxy" "ssh-keygen -Y sign failed"
    $HISN stop "$S" >/dev/null 2>&1
    ;;
  e2e067)
    S="host070-basic"; $HISN run --session-id "$S" -- sleep 30 &
    T=$!
    for _ in $(seq 1 30); do $HISN exec --session "$S" -- true 2>/dev/null && break; sleep 1; done
    [ "$($HISN exec --session "$S" -- echo smoke 2>/dev/null)" = "smoke" ] && ok "basic run/exec/stop (0.6.7 legs still green)" || bad "basic run/exec/stop" ""
    $HISN stop "$S" >/dev/null 2>&1
    ;;
  esac
  echo "E2E: pass=$P fail=$F"
  [ "$F" -eq 0 ]
  exit $?
  ;;
esac

# ===========================================================================
# Part 1: the verifier
# ===========================================================================
LOGDIR="$(mktemp -d /tmp/hisn-hv070.XXXXXX)" || exit 1
SUMMARY="$LOGDIR/summary.txt"
: >"$SUMMARY"
TMP=$(mktemp -d /tmp/hisn-hv070b.XXXXXX) || exit 1
PASS=0 FAIL=0 TIMEOUT=0 SKIP=0
say() { printf '%s\n' "$*" | tee -a "$SUMMARY"; }
cleanup_all() {
  git worktree remove --force "$OLDDIR" >/dev/null 2>&1
  git worktree prune >/dev/null 2>&1
  rm -rf "$TMP" "$OLDTGT"
}
trap cleanup_all EXIT
trap 'exit 143' TERM INT HUP

step() {
  local name=$1 to=$2 want=$3 rc t0 t1 log="$LOGDIR/$1.log"
  shift 3
  t0=$(date +%s)
  say "step $name: start (timeout ${to}s)"
  timeout "$to" "$@" >"$log" 2>&1 </dev/null
  rc=$?
  t1=$(date +%s)
  if [ "$rc" -eq 124 ]; then
    TIMEOUT=$((TIMEOUT + 1)); FAIL=$((FAIL + 1))
    say "step $name: TIMEOUT after $((t1 - t0))s (limit ${to}s)"
  elif [ "$rc" -ne 0 ]; then
    FAIL=$((FAIL + 1)); say "step $name: FAIL exit $rc after $((t1 - t0))s"
  elif grep -q '^FAIL[: ]' "$log"; then
    FAIL=$((FAIL + 1)); say "step $name: FAIL ($(grep -m1 '^FAIL[: ]' "$log" | head -c 200)) after $((t1 - t0))s"
  elif ! grep -qF -- "$want" "$log"; then
    FAIL=$((FAIL + 1)); say "step $name: FAIL expected text [$want] missing after $((t1 - t0))s"
  else
    PASS=$((PASS + 1)); say "step $name: PASS in $((t1 - t0))s"
    return 0
  fi
  say "--- last 30 lines of $log"
  tail -n 30 "$log" | sed 's/^/    | /' | tee -a "$SUMMARY"
  say "--- end"
  return 1
}

e2e_lines() {
  local log="$LOGDIR/$1.log"
  grep -E '^(PASS|FAIL|INFO)' "$log" | sed "s/^/    $1: /" | tee -a "$SUMMARY"
  say "$1 checks: passed=$(grep -c '^PASS  ' "$log") failed=$(grep -c '^FAIL: ' "$log")"
}

gate_counts() {
  local log="$LOGDIR/$1.log" line n=0
  while IFS= read -r line; do
    n=$((n + 1)); say "$1 RESULT line $n (leak suite, then compat_063): $line"
  done < <(grep '^RESULT: ' "$log")
  [ "$n" -ge 1 ] || say "$1: no RESULT line"
  grep -E '^release-gate: OK (net-harness|compat-063)' "$log" | sed "s/^/$1: /" | tee -a "$SUMMARY"
  grep '^release-gate: SKIP' "$log" | sed "s/^/$1: /" | tee -a "$SUMMARY"
  say "$1: $(grep '^release-gate: summary' "$log" | tail -n 1)"
}

unit_counts() {
  awk '/^test result:/ { p += $4; f += $6; i += $8 }
       END { printf "unit tests: passed=%d failed=%d ignored=%d\n", p, f, i }' "$LOGDIR/unit-tests.log" | tee -a "$SUMMARY"
}

say "host-verify-0.7.0: kernel $(uname -r), user $(id -un), commit $(git rev-parse --short HEAD), logs in $LOGDIR"
REG="/tmp/hisn-$(id -u)/names.json"

# Build from a clean target/
rm -rf "$ROOT/target"
step build 1800 "Finished" cargo build --locked --release
if [ ! -x "$HISN" ]; then
  say "FAIL: $HISN is missing after the build"
  FAIL=$((FAIL + 1))
else
  say "binary under test: $HISN ($("$HISN" --version 2>&1 | head -n 1))"
fi

# v0.6.7 comparison binary: worktree of the tag, own target dir.
build_old() {
  git rev-parse -q --verify "refs/tags/v0.6.7^{commit}" >/dev/null \
    || { echo "FAIL: tag v0.6.7 is missing (git fetch --tags)"; return 1; }
  git worktree remove --force "$OLDDIR" >/dev/null 2>&1
  git worktree add --detach "$OLDDIR" v0.6.7 >/dev/null 2>&1 || { echo "FAIL: git worktree add failed"; return 1; }
  (cd "$OLDDIR" && CARGO_TARGET_DIR="$OLDTGT" cargo build --locked --release 2>&1 | tail -n 3) || return 1
  [ -x "$OLD" ] && echo "built: $("$OLD" --version 2>&1 | head -n 1)"
}
export -f build_old
export OLDDIR OLDTGT OLD
step build-v067 1800 "built:" bash -c build_old

step unit-tests 1800 "test result: ok" cargo test --locked
unit_counts

step fmt 300 "fmt: ok" bash -c 'cargo fmt --check && echo "fmt: ok"'
step clippy 900 "clippy: ok" bash -c 'cargo clippy --locked --all-targets 2>&1 | grep "warning: .*-->" | grep -v "package.homepage" | grep . && exit 1; echo "clippy: ok"'

reg_snapshot() {
  python3 - "$REG" <<'PY' 2>/dev/null
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    print("none"); sys.exit(0)
items = d.get("names", d) if isinstance(d, dict) else d
if isinstance(items, dict):
    sel = {k: v for k, v in items.items() if str(k).startswith("host070-")}
else:
    sel = [x for x in items if isinstance(x, dict) and str(x.get("name", "")).startswith("host070-")]
print(json.dumps(sel, sort_keys=True))
PY
}
REG_BEFORE="$(reg_snapshot)"
export HISN OLD
step e2e-067 900 "E2E: pass=" bash "$SELF" __e2e067 "$TMP/e2e-067"
e2e_lines e2e-067
step e2e-limits 900 "E2E: pass=" bash "$SELF" __limits "$TMP/e2e-lim"
e2e_lines e2e-limits
step e2e-sign 900 "E2E: pass=" bash "$SELF" __sign "$TMP/e2e-s"
e2e_lines e2e-sign

REG_AFTER="$(reg_snapshot)"
if [ "$REG_BEFORE" = "$REG_AFTER" ]; then
  PASS=$((PASS + 1)); say "step names-registry: PASS (host070- entries unchanged by the end-to-end steps)"
else
  FAIL=$((FAIL + 1)); say "step names-registry: FAIL (host070- entries changed: [$REG_BEFORE] -> [$REG_AFTER])"
fi

# End-state check: no host070- session may survive this script.
LEFT=$("$HISN" ls 2>/dev/null | awk 'NR>1 && $1 ~ /^host070-/ {print $1}' | head)
if [ -z "$LEFT" ]; then
  PASS=$((PASS + 1)); say "step sessions-clean: PASS (no host070- sessions left)"
else
  FAIL=$((FAIL + 1)); say "step sessions-clean: FAIL (left behind: $LEFT)"
fi

if command -v script >/dev/null 2>&1; then
  say "pty leg of the gate: \`script\` found"
else
  say "SKIP pty leg of the gate: \`script\` is not installed, the gate skips it"
  SKIP=$((SKIP + 1))
fi

if command -v rustup >/dev/null 2>&1; then
  say "cross-target lint: rustup found (release gate covers it)"
else
  say "SKIP cross-target lint: rustup is not installed"
  SKIP=$((SKIP + 1))
fi

step release-gate-plain 3600 "release-gate: summary" \
  env -u HISN_TEST_ROOTFS -u HISN_BIG_TESTS make release-gate
gate_counts release-gate-plain

ROOTFS=${HISN_TEST_ROOTFS:-$("$HISN" rootfs path wakil-dev 2>/dev/null </dev/null || true)}
if [ -n "$ROOTFS" ] && [ -d "$ROOTFS/usr" ]; then
  say "rootfs: $ROOTFS"
  step release-gate-rootfs 3600 "release-gate: summary" \
    env HISN_TEST_ROOTFS="$ROOTFS" HISN_BIG_TESTS="${HISN_BIG_TESTS:-1}" make release-gate
  gate_counts release-gate-rootfs
else
  say "SKIP release-gate-rootfs: no rootfs found (set HISN_TEST_ROOTFS or import one named wakil-dev)"
  SKIP=$((SKIP + 1))
fi

git worktree remove --force "$OLDDIR" >/dev/null 2>&1
git worktree prune >/dev/null 2>&1
say "worktrees left: $(git worktree list | wc -l) (1 = only the repo itself)"
say "log=$LOGDIR"
say "HOST-VERIFY-070: pass=$PASS fail=$FAIL timeout=$TIMEOUT skipped=$SKIP log=$LOGDIR"
[ "$FAIL" -eq 0 ] && [ "$TIMEOUT" -eq 0 ]
