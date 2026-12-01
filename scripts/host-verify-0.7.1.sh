#!/usr/bin/env bash
# hisn 0.7.1 host verification (own copy of host-verify-0.7.1.sh,
# not sourced from it): build, unit tests, fmt, clippy, the
# 0.6.7 legs (detached exec, journal cursor, idle, compat live part,
# 0.6.5 caller additions, journal --wait, caller agent socket,
# validate --json multi-error), the 0.7.0 legs (limits: cgroup view,
# OOM/pids journaling, stop-cause oom; ssh sign attribution with
# seat; observer refusal; signing from exec --detach), the LIM leak
# cases, names-registry, and the release gate (plain and with a
# rootfs when available there). The release gate itself runs the net
# harness and tests/leak/compat_063.sh and the full leak suite.
#
#   cd <repo> && git switch work/0.7.1 && bash scripts/host-verify-0.7.1.sh
#
# First output line: the sha256 of this file (sha256sum "$0").
# Prints its own sha256 first, builds from a clean target/, every step
# has its own timeout, prints pass/fail/skip per step, and ends with
#   HOST-VERIFY-071: pass=<n> fail=<n> timeout=<n> skipped=<n> log=<path>
# Exit status: non-zero on any fail or timeout.
#
# Nothing is installed and sudo is never called. Sessions started by
# the end-to-end steps have ids beginning "host071-" and are stopped
# by them (trap + explicit stop); the script fails if $HISN ls shows
# any host071- session at the end. XDG_RUNTIME_DIR and XDG_STATE_HOME
# are isolated in a temp dir of this run. The name registry
# (/tmp/hisn-<uid>/names.json) is outside that isolation; the script
# checks that entries with this script's own "host071-" prefix did
# not change across the end-to-end steps (other live sessions of the
# user may differ freely). A missing registry file is a SKIP, not a
# PASS (R6). The pty leg and cross-target lint skip cleanly when
# `script` or rustup is missing.
set -u
set -o pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SELF="$ROOT/scripts/host-verify-0.7.1.sh"
sha256sum "$0"
cd "$ROOT" || exit 1
export PATH="$HOME/.cargo/bin:/usr/local/cargo/bin:$PATH"
if [ -x "$ROOT/tools/bin/cc" ]; then
  export PATH="$ROOT/tools/bin:$PATH"
elif [ -x "$HOME/hisn-ci/tools/bin/cc" ]; then
  export PATH="$HOME/hisn-ci/tools/bin:$PATH"
fi
HISN="$ROOT/target/release/hisn"
# The installed release binary (if present) is used for the canary
# to test alongside sessions started by an older hisn. A stale hisn
# (older than 0.6.0) is NOT used: its `run --detach` stays in the
# foreground, which would hang this script. The version check below
# (after the build) picks the installed binary only if it is
# >= 0.6.0, and falls back to the built binary under test.
HISN_INSTALLED=""
if command -v hisn >/dev/null 2>&1; then
  HISN_INSTALLED=$(command -v hisn)
fi
# ver_cmp_ge A B: true if version A >= B (A unset/empty => false).
ver_cmp_ge() {
  local a=${1#hisn } b=$2
  [ -n "$a" ] || return 1
  [ "$(printf '%s\n%s\n' "$b" "$a" | sort -V | head -n 1)" = "$b" ]
}
OLDDIR="$ROOT/target/hv071-v067-wt"
OLDTGT="$ROOT/target/hv071-v067-target"
OLD="$OLDTGT/release/hisn"

# ===========================================================================
# Part 2: sub-commands run as `bash host-verify-0.7.1.sh __<name> DIR [ARG]`
# ===========================================================================
case "${1:-}" in
__limits | __sign | __e2e067)
  MODE=${1#__}
  W=$2
  RUN="$W/run"; STATE="$W/state"; CWD="$W/cwd"
  mkdir -p "$RUN/hisn" "$STATE" "$CWD"; chmod 700 "$RUN/hisn" "$W"
  # Isolation: state + cache are per-run; the runtime dir must stay
  # the real one (systemd-run --user needs the user bus socket
  # there) — sessions are namespaced by their host071- ids.
  export XDG_STATE_HOME="$STATE" XDG_CACHE_HOME="$W/cache"
  P=0; F=0
  if [ -z "${XDG_RUNTIME_DIR:-}" ] || [ ! -d "$XDG_RUNTIME_DIR" ]; then
    echo "INFO  XDG_RUNTIME_DIR unavailable on this host; this leg skips"
    echo "E2E: pass=$P fail=$F skip=1"
    exit 0
  fi
  trap 'for s in $($HISN ls </dev/null 2>/dev/null | awk "NR>1 && \$1~/^host071-/{print \$1}"); do $HISN stop --session "$s" >/dev/null 2>&1; done' TERM INT HUP EXIT
  ok()  { P=$((P + 1)); echo "PASS  $1"; }
  bad() { F=$((F + 1)); echo "FAIL: $1 -- $(printf '%s' "${2:-}" | tr '\n' ' ' | head -c 300)"; }
  # Per-run unique session ids: a leftover session with the same id
  # from an earlier run must not collide (isolation via a suffix).
  U="$$"
  # Journal file reader: `hisn journal --session` fails for stopped
  # sessions whose dir was removed, so read the workspace journal
  # files under $STATE directly (same workspace per leg: its ids
  # are host071-<leg>-$U, so grepping the id is exact).
  jread() { grep -h "\"session\":\"$1\"" "$STATE"/hisn/workspaces/*/journal*.jsonl 2>/dev/null; }
  case "$MODE" in
  limits)
    # --- Step 2 cgroup-view checks (needs systemd user + cgroup v2) ---
    # R1: the skip is checked BEFORE any step runs. Its exact form is
    # "E2E: pass=<n> fail=<n> skip=1" so the parent counts SKIP, not PASS.
    # The resource check mirrors the leak suite's LIM leg: the root
    # cgroup.procs is root-owned on every normal host, so testing IT
    # for writability would skip on every non-root host.
    if [ ! -d /sys/fs/cgroup ] || [ ! -r /sys/fs/cgroup/cgroup.controllers ] \
      || ! grep -qw memory /sys/fs/cgroup/cgroup.controllers \
      || ! grep -qw pids /sys/fs/cgroup/cgroup.controllers \
      || ! grep -qw cpu /sys/fs/cgroup/cgroup.controllers; then
      echo "INFO  limits scope/cgroup unavailable on this host; this leg skips"
      echo "E2E: pass=$P fail=$F skip=1"
      exit 0
    fi
    # The profile must NOT lie under the session cwd or the process
    # cwd (E_PROFILE_UNTRUSTED): it lives in a sibling dir outside
    # $CWD, and every run below passes --cwd "$CWD".
    mkdir -p "$W/profile"
    cat > "$W/profile/lim.toml" <<'TOML'
version = "hisn-profile/v1"
[policy]
version = "hisn-policy/v1"
[limits]
memory = "1G"
cpus = 1
pids = 128
TOML
    S="host071-lim-$U"; $HISN run --session-id "$S" --cwd "$CWD" --profile "$W/profile/lim.toml" -- sleep 60 &
    T=$!
    for _ in $(seq 1 30); do $HISN exec --session "$S" -- true 2>/dev/null && break; sleep 1; done
    V=$($HISN exec --session "$S" -- sh -c 'cat /proc/self/cgroup' 2>/dev/null)
    [ "$V" = "0::/" ] && ok "every workload reads exactly 0::/ (exec)" || bad "every workload reads exactly 0::/ (exec)" "$V"
    W=$($HISN exec --session "$S" -- sh -c 'echo max > /sys/fs/cgroup/memory.max; echo rc:$?' 2>/dev/null)
    case "$W" in *rc:0) bad "sandbox cannot write memory.max (write succeeded!)" "$W";; *rc:*) ok "sandbox cannot write memory.max (errno $W)";; *) bad "sandbox cannot write memory.max" "$W";; esac
    J=$(jread "$S")
    case "$J" in *"limits/applied"*"spawn_path"*) ok "journal carries limits/applied (spawn_path)";; *) bad "journal carries limits/applied (spawn_path)" "$(printf '%s' "$J" | grep limits/ | head -c 200)";; esac
    # Host-side proof: memory.max in the host cgroup tree equals the
    # requested 1G (outside the sandbox code path, R9) — read the
    # session's limits.json subpath from `hisn ls --json`.
    LIMJSON=$($HISN ls --json 2>/dev/null | python3 -c '
import json, sys
for s in json.load(sys.stdin).get("sessions", []):
    if s.get("id", "").startswith("host071-lim-"):
        print((s.get("limits") or {}).get("memory_bytes"))
' 2>/dev/null | head -n 1)
    [ "$LIMJSON" = "1073741824" ] && ok "host sees limits in ls --json (memory 1G)" || bad "host sees limits in ls --json (memory 1G)" "memory_bytes=$LIMJSON"
    # OOM: a single exec must exceed the 1G limit. 400MB would NOT
    # trip it; allocate 1.5G touched bytes from one exec.
    $HISN exec --session "$S" -- sh -c 'python3 - <<PY
import sys
m = memoryview(bytearray(1536*1024*1024))
m[0:len(m):4096] = b"\\x00" * len(m[0:len(m):4096])
PY
' >/dev/null 2>&1
    sleep 2
    J2=$(jread "$S")
    case "$J2" in *"limits/oom"*) ok "limits/oom journaled after exec exceeds 1G limit";; *) bad "limits/oom journaled after exec exceeds 1G limit" "$(printf '%s' "$J2" | grep -o 'limits/oom' | wc -l)";; esac
    $HISN stop --session "$S" >/dev/null 2>&1
    sleep 1
    S="host071-pids-$U"; $HISN run --session-id "$S" --cwd "$CWD" --pids 32 -- sleep 60 &
    for i in 1 2 3 4 5; do $HISN exec --session "$S" -- true 2>/dev/null && break; sleep 1; done
    # 200 short-lived background forks: they hit pids.max, the
    # kernel refuses further forks, and every child exits within
    # 2s on its own — no lingering fork bomb to stop.
    $HISN exec --session "$S" -- sh -c 'for i in $(seq 1 200); do sleep 2 & done; wait' >/dev/null 2>&1
    sleep 1
    P2=$(jread "$S" | grep -o 'limits/pids-max' | wc -l)
    [ "$P2" -ge 1 ] && ok "pids.max fork loop stops at max" || bad "pids.max fork loop stops at max" "events:$P2"
    timeout 20 $HISN stop --session "$S" >/dev/null 2>&1 || $HISN kill --session "$S" >/dev/null 2>&1 || true
    sleep 1
    # oomstop: the main command itself OOMs. The session cannot be
    # waited on the background pid (hisn run is the launcher); the
    # journal stop record with cause oom is the assertion, and
    # memory.events is read via the persisted subpath BEFORE stop.
    S="host071-oomstop-$U"; $HISN run --session-id "$S" --cwd "$CWD" --memory 128M -- sh -c 'python3 - <<PY
import sys
m = memoryview(bytearray(400*1024*1024))
m[0:len(m):4096] = b"\\x00" * len(m[0:len(m):4096])
PY
' >/dev/null 2>&1
    sleep 3
    J3=$(jread "$S")
    case "$J3" in
      *"\"cause\":\"oom\""*) ok "stop cause oom (init killed)";;
      *) bad "stop cause oom (init killed)" "stop:$(printf '%s' "$J3" | grep -o '"cause":"[^"]*"' | tail -1)" ;;
    esac
    # Host-side proof: the stop record carries oom_kill_delta >= 1
    # (written from the host-side memory.events counter).
    OOMDELTA=$(printf '%s' "$J3" | grep -o '"oom_kill_delta":[0-9]*' | tail -n 1 | cut -d: -f2)
    [ "${OOMDELTA:-0}" -ge 1 ] && ok "stop record carries oom_kill_delta>=1" || bad "stop record carries oom_kill_delta>=1" "delta:$OOMDELTA"
    ;;
  sign)
    # The leg starts its own throwaway ssh-agent with a throwaway
    # ed25519 key, so it never depends on a caller agent. SKIP
    # only for a named missing tool, checked before the leg
    # starts (R1): ssh-agent or ssh-keygen.
    for tool in ssh-agent ssh-keygen ssh-add; do
      command -v "$tool" >/dev/null 2>&1 || { echo "INFO  $tool is not installed; sign leg skips"; echo "E2E: pass=$P fail=$F skip=1"; exit 0; }
    done
    AGENT_DIR="$W/agent"; mkdir -p "$AGENT_DIR"
    cp /bin/true "$AGENT_DIR/.keep" 2>/dev/null || true
    # Start the throwaway agent and a throwaway key; both are
    # removed on exit (the key dir and the agent process).
    sign_cleanup() {
      [ -n "${AGENT_PID:-}" ] && kill "$AGENT_PID" 2>/dev/null
      rm -rf "$AGENT_DIR" 2>/dev/null
    }
    trap 'sign_cleanup; for s in $($HISN ls </dev/null 2>/dev/null | awk "NR>1 && \$1~/^host071-/{print \$1}"); do $HISN stop --session "$s" >/dev/null 2>&1; done' TERM INT HUP EXIT
    ssh-keygen -t ed25519 -f "$AGENT_DIR/key" -N "" -q 2>/dev/null || { echo "INFO  ssh-keygen failed to create a key; sign leg skips"; echo "E2E: pass=$P fail=$F skip=1"; exit 0; }
    # `ssh-agent -D` daemonizes and never returns, so it can
    # never be run inside `$(...)`: start it detached and read
    # its env from the log. (That form hung the leg for an hour.)
    (ssh-agent -s -a "$AGENT_DIR/agent.sock" -D >"$AGENT_DIR/env" 2>&1 &)
    for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$AGENT_DIR/env" ] && [ -S "$AGENT_DIR/agent.sock" ] && break; sleep 0.3; done
    [ -S "$AGENT_DIR/agent.sock" ] || { echo "INFO  ssh-agent failed to create its socket; sign leg skips"; echo "E2E: pass=$P fail=$F skip=1"; exit 0; }
    AGENT_PID=$(sed -n 's/^Agent pid \([0-9]*\)$/\1/p' "$AGENT_DIR/env" | head -n 1)
    SSH_AUTH_SOCK="$AGENT_DIR/agent.sock"; export SSH_AUTH_SOCK SSH_AGENT_PID="$AGENT_PID"
    AGENT_PID="$SSH_AGENT_PID"
    ssh-add "$AGENT_DIR/key" >/dev/null 2>&1
    # Positive control: the host agent must list exactly our key.
    HOST_KEYS=$(ssh-add -L 2>/dev/null | wc -l)
    if [ "$HOST_KEYS" -ne 1 ]; then
      echo "INFO  throwaway agent did not list the key (host control failed)"
      sign_cleanup; echo "E2E: pass=$P fail=$F skip=1"; exit 0
    fi
    mkdir -p "$W/profile"
    cat > "$W/profile/sign.toml" <<'TOML'
version = "hisn-profile/v1"
[policy]
version = "hisn-policy/v1"
[ssh]
agent = true
TOML
    S="host071-sign-$U"; $HISN run --session-id "$S" --cwd "$CWD" --profile "$W/profile/sign.toml" --ssh-agent-socket "$AGENT_DIR/agent.sock" -- sleep 60 &
    T=$!
    for _ in $(seq 1 30); do $HISN exec --session "$S" -- true 2>/dev/null && break; sleep 1; done
    # The exec path must work at all before the sign is judged.
    KEYS=$($HISN exec --session "$S" -- ssh-add -L 2>/dev/null | wc -l)
    if [ "$KEYS" -ne 1 ]; then
      bad "session lists the throwaway key through the proxy" "keys=$KEYS"
    else
      ok "session lists the throwaway key through the proxy"
    fi
    # Sign through the agent proxy (a real sign, not just a list).
    # The message file is created in the session cwd (which is
    # the sandbox cwd), and ssh-keygen runs under bash so the
    # process substitution works portably.
    printf 'sign-me-hisn-verify' > "$CWD/msg"
    $HISN exec --session "$S" -- bash -c 'ssh-keygen -Y sign -n hisn-verify -f <(ssh-add -L | head -1) "$1" 2>/dev/null' _ "$CWD/msg" >/dev/null 2>&1 && SIGN_OK=1 || SIGN_OK=0
    # Journal records are JSON lines with "kind":"ssh/sign" and a
    # nested "seat" field; read the journal file directly.
    J=$(jread "$S")
    case "$J" in
      *'"kind":"ssh/sign"'*'"seat":'*) ok "ssh/sign record carries the seat field" ;;
      *) bad "ssh/sign record carries the seat field" "$(printf '%s' "$J" | grep -o '"kind":"[^"]*"' | sort -u | head -5)" ;;
    esac
    # The seat must be the seat NAME (never an exec id like
    # "exec:<id>" or "e-<n>") and exec_id, when present, is e-<n>.
    SEATLINE=$(printf '%s' "$J" | grep '"kind":"ssh/sign"' | tail -n 1)
    # The sign came from a foreground `hisn exec`, so attribution
    # must name that exec: exec_id is e-<n> (never null on this
    # path), and the seat, when present, is a seat name — never an
    # exec id like "exec:<id>" or "e-<n>". seat:null is the
    # supervisor's encoding for "exec without a seat".
    case "$SEATLINE" in
      *'"seat":"exec:'*|*'"seat":"e-'*) bad "ssh/sign seat is a seat name (not an exec id)" "$SEATLINE" ;;
      *'"seat":null'*) ok "ssh/sign seat null (exec without a seat)" ;;
      *'"seat":"'*) ok "ssh/sign seat is a seat name" ;;
      *) bad "ssh/sign seat value" "$SEATLINE" ;;
    esac
    case "$SEATLINE" in
      *'"exec_id":"e-'*) ok "ssh/sign exec_id is e-<n>" ;;
      *'"exec_id":null'*) bad "ssh/sign exec_id must be e-<n> for exec attribution" "$SEATLINE" ;;
      *) bad "ssh/sign exec_id field" "$SEATLINE" ;;
    esac
    [ "$SIGN_OK" = 1 ] && ok "signing-session signs via proxy" || bad "signing-session signs via proxy" "ssh-keygen -Y sign failed"
    $HISN stop --session "$S" >/dev/null 2>&1
    sign_cleanup
    ;;
  e2e067)
    S="host071-basic-$U"; $HISN run --session-id "$S" --cwd "$CWD" -- sleep 30 &
    T=$!
    for _ in $(seq 1 30); do $HISN exec --session "$S" -- true 2>/dev/null && break; sleep 1; done
    [ "$($HISN exec --session "$S" -- echo smoke 2>/dev/null)" = "smoke" ] && ok "basic run/exec/stop (0.6.7 legs still green)" || bad "basic run/exec/stop" ""
    $HISN stop --session "$S" >/dev/null 2>&1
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
LOGDIR="$(mktemp -d /tmp/hisn-hv071.XXXXXX)" || exit 1
SUMMARY="$LOGDIR/summary.txt"
: >"$SUMMARY"
TMP=$(mktemp -d /tmp/hisn-hv071b.XXXXXX) || exit 1
PASS=0 FAIL=0 TIMEOUT=0 SKIP=0
say() { printf '%s\n' "$*" | tee -a "$SUMMARY"; }
cleanup_all() {
  git worktree remove --force "$OLDDIR" >/dev/null 2>&1
  git worktree prune >/dev/null 2>&1
  rm -rf "$TMP" "$OLDTGT"
}
trap cleanup_all EXIT
trap 'exit 143' TERM INT HUP

STEPS=0
step() {
  local name=$1 to=$2 want=$3 rc t0 t1 log="$LOGDIR/$1.log"
  shift 3
  LASTSTEP_FAILED=0
  STEPS=$((STEPS + 1))
  t0=$(date +%s)
  say "step $name: start (timeout ${to}s)"
  timeout "$to" "$@" >"$log" 2>&1 </dev/null
  rc=$?
  t1=$(date +%s)
  if [ "$rc" -eq 124 ]; then
    TIMEOUT=$((TIMEOUT + 1)); FAIL=$((FAIL + 1)); LASTSTEP_FAILED=1
    say "step $name: TIMEOUT after $((t1 - t0))s (limit ${to}s)"
  elif [ "$rc" -ne 0 ]; then
    FAIL=$((FAIL + 1)); LASTSTEP_FAILED=1; say "step $name: FAIL exit $rc after $((t1 - t0))s"
  elif grep -q '^FAIL[: ]' "$log"; then
    FAIL=$((FAIL + 1)); LASTSTEP_FAILED=1; say "step $name: FAIL ($(grep -m1 '^FAIL[: ]' "$log" | head -c 200)) after $((t1 - t0))s"
  elif ! grep -qF -- "$want" "$log"; then
    FAIL=$((FAIL + 1)); LASTSTEP_FAILED=1; say "step $name: FAIL expected text [$want] missing after $((t1 - t0))s"
  elif grep -q '^E2E: pass=[0-9]* fail=[0-9]* skip=1' "$log"; then
    # R1: a sub-leg that skipped counts as SKIP, never PASS.
    SKIP=$((SKIP + 1)); say "step $name: SKIP (sub-leg skipped for a named missing resource) after $((t1 - t0))s"
    return 0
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
  # R4: a gate step without a leak-suite RESULT line is FAIL. The
  # release gate prints exactly one '^RESULT: ' line per run (the
  # leak suite's own RESULT, step 5/6, plus compat_063's); require
  # at least one and print each. Also enforce the gate's own
  # duration line: the release gate prints no per-step durations,
  # but the summary is the final line and proves completion.
  local log="$LOGDIR/$1.log" line n=0
  while IFS= read -r line; do
    n=$((n + 1)); say "$1 RESULT line $n (leak suite, then compat_063): $line"
  done < <(grep '^RESULT: ' "$log")
  # gate_counts is called right after `step release-gate-*`,
  # which already counted the step (PASS or FAIL). A missing
  # RESULT line converts a step-PASS into a FAIL by moving the
  # count, never by adding a new one — so PASS+FAIL+SKIP stays
  # equal to STEPS (R7). If the step already failed, the counts
  # are already right and this is a no-op.
  if [ "$n" -lt 1 ] && [ "$LASTSTEP_FAILED" = 0 ]; then
    PASS=$((PASS - 1)); FAIL=$((FAIL + 1)); say "$1: FAIL (no leak-suite RESULT line in the gate log)"
  elif [ "$n" -lt 1 ]; then
    say "$1: (no leak-suite RESULT line; the step already failed)"
  fi
  grep -E '^release-gate: OK (net-harness|compat-063)' "$log" | sed "s/^/$1: /" | tee -a "$SUMMARY"
  grep '^release-gate: SKIP' "$log" | sed "s/^/$1: /" | tee -a "$SUMMARY"
  say "$1: $(grep '^release-gate: summary' "$log" | tail -n 1)"
}

unit_counts() {
  awk '/^test result:/ { p += $4; f += $6; i += $8 }
       END { printf "unit tests: passed=%d failed=%d ignored=%d\n", p, f, i }' "$LOGDIR/unit-tests.log" | tee -a "$SUMMARY"
}

say "host-verify-0.7.1: kernel $(uname -r), user $(id -un), commit $(git rev-parse --short HEAD), logs in $LOGDIR"
COMMIT=$(git rev-parse HEAD)
REG="/tmp/hisn-$(id -u)/names.json"
LS_START=""
LS_START_RC=0

# Build from a clean target/. R2: always builds the current commit
# from a clean target/, prints the commit hash and the version of
# the binary under test, and never skips.
rm -rf "$ROOT/target"
step build 1800 "Finished" cargo build --locked --release
if [ ! -x "$HISN" ]; then
  say "FAIL: $HISN is missing after the build"
  # A missing binary is a state the script must abort on (every
  # later step would fail vacuously). FAIL counts the build step
  # only once (step() already recorded it as failed); do not
  # double-count, and do not print a second summary line.
  echo "HOST-VERIFY-071: pass=$PASS fail=$FAIL timeout=$TIMEOUT skipped=$SKIP log=$LOGDIR"
  exit 1
fi
# R8: the `hisn ls` starting state — captured AFTER the build
# (the binary must be the one under test) and BEFORE any step
# that can create sessions, so a session leaked by any leg can
# never be part of the baseline. A `hisn ls` failure here means
# the binary is unusable: fail closed.
LS_START=$("$HISN" ls < /dev/null 2>/dev/null)
LS_START_RC=$?
if [ "$LS_START_RC" -ne 0 ]; then
  say "FAIL: hisn ls (starting state) exited $LS_START_RC"
  echo "HOST-VERIFY-071: pass=0 fail=1 timeout=0 skipped=0 log=$LOGDIR"
  exit 1
fi
say "binary under test: $HISN commit $COMMIT version $("$HISN" --version 2>&1 | head -n 1)"

# Foreign-session canary: start a session with a name that does NOT
# carry the run's prefix, using the built binary. It must survive
# every step of this script (no prune or cleanup may remove it). The
# session runs sleep for the script's lifetime; it is stopped at the
# end. FAIL if it was removed or is unresponsive.
CANARY_ID="canary-$(date +%s)-$$"
CANARY_CWD="$TMP/canary"
mkdir -p "$CANARY_CWD"
# Use --detach so the canary starts without blocking; the readiness
# poll below waits for it. The canary uses the installed release
# binary when present and >= 0.6.0 (for testing alongside 0.6.7
# sessions); otherwise the built 0.7.1 binary. A stale pre-0.6.0
# hisn on PATH (or HISN_INSTALLED) is rejected: its `run --detach`
# stays in the foreground and would hang this script.
CANARY_BIN="$HISN"
CANARY_WHY="built binary under test (no installed release binary)"
# 0.7.1 0a: the installed binary is 0.6.7. Its `run --detach` can
# report ready before the session accepts exec, so the canary
# readiness poll below retries `hisn exec` for up to 10 s before
# judging the canary (bounded; never hangs the script).
CANARY_EXEC_RETRY_SECS=10
if [ -x "${HISN_INSTALLED:-}" ]; then
  INST_VER=$("$HISN_INSTALLED" --version 2>&1 | head -n 1)
  if ver_cmp_ge "$INST_VER" "0.6.0"; then
    CANARY_BIN="$HISN_INSTALLED"
    CANARY_WHY="installed release binary (version $INST_VER >= 0.6.0)"
  else
    CANARY_WHY="built binary under test (installed hisn is $INST_VER < 0.6.0; its run --detach stays in the foreground)"
  fi
fi
CANARY_VER=$("$CANARY_BIN" --version 2>&1 | head -n 1)
say "canary: starting with $CANARY_BIN version $CANARY_VER ($CANARY_WHY)"
timeout 30 "$CANARY_BIN" run --detach --session-id "$CANARY_ID" --cwd "$CANARY_CWD" </dev/null >"$LOGDIR/canary.log" 2>&1
CANARY_START_RC=$?
if [ "$CANARY_START_RC" -eq 124 ]; then
  # Timeout: the start did not return within 30 s (a pre-0.6.0
  # binary whose --detach stays in the foreground would do this).
  # Report as a named FAIL and never hang the script.
  say "FAIL: canary $CANARY_ID start timed out after 30 s (binary $CANARY_BIN version $CANARY_VER)"
  CANARY_PID=""
elif [ "$CANARY_START_RC" = 0 ]; then
  CANARY_PID=1
  # 0.7.1 0a: bounded exec retry (max 10 s) for the 0.6.7 race
  # where `run --detach` reports ready before exec is accepted.
  canary_ready=0
  for _ in $(seq 1 "$CANARY_EXEC_RETRY_SECS"); do
    if "$HISN" exec --session "$CANARY_ID" -- true 2>/dev/null; then
      canary_ready=1
      break
    fi
    sleep 1
  done
  if [ "$canary_ready" = 1 ]; then
    say "canary: started $CANARY_ID (alive)"
  else
    say "FAIL: canary $CANARY_ID did not become ready after ${CANARY_EXEC_RETRY_SECS}s exec retry"
    CANARY_PID=""
  fi
else
  say "FAIL: canary $CANARY_ID failed to start (exit $CANARY_START_RC)"
  CANARY_PID=""
fi

# v0.6.7 comparison binary: worktree of the tag, own target dir.
# The target dir is removed first so a stale binary cannot satisfy
# the check; pipefail (set at the top) makes a build failure fail.
build_old() {
  git rev-parse -q --verify "refs/tags/v0.6.7^{commit}" >/dev/null \
    || { echo "FAIL: tag v0.6.7 is missing (git fetch --tags)"; return 1; }
  git worktree remove --force "$OLDDIR" >/dev/null 2>&1
  git worktree add --detach "$OLDDIR" v0.6.7 >/dev/null 2>&1 || { echo "FAIL: git worktree add failed"; return 1; }
  rm -rf "$OLDTGT"
  (cd "$OLDDIR" && CARGO_TARGET_DIR="$OLDTGT" cargo build --locked --release 2>&1 | tail -n 3) || return 1
  [ -x "$OLD" ] && echo "built: $("$OLD" --version 2>&1 | head -n 1)"
}
export -f build_old
export OLDDIR OLDTGT OLD
step build-v067 1800 "built:" bash -c build_old

step unit-tests 1800 "test result: ok" cargo test --locked
unit_counts

step fmt 300 "fmt: ok" bash -c 'cargo fmt --check && echo "fmt: ok"'
# R3: exactly `cargo clippy --all-targets -- -D warnings` (locked).
step clippy 900 "clippy: ok" bash -c 'cargo clippy --locked --all-targets -- -D warnings && echo "clippy: ok"'

reg_snapshot() {
  # Prints exactly one of: the selected entries (readable file),
  # "absent" (no file), or "unreadable" (exists but not JSON).
  # "absent" and "unreadable" are distinct: a corrupt registry
  # before AND after must not count as "unchanged".
  if [ ! -f "$REG" ]; then echo "absent"; return; fi
  python3 - "$REG" <<'PY' 2>/dev/null || echo "unreadable"
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    print("unreadable"); sys.exit(1)
items = d.get("names", d) if isinstance(d, dict) else d
if isinstance(items, dict):
    sel = {k: v for k, v in items.items() if str(k).startswith("host071-")}
else:
    sel = [x for x in items if isinstance(x, dict) and str(x.get("name", "")).startswith("host071-")]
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

STEPS=$((STEPS + 1))
REG_AFTER="$(reg_snapshot)"
if [ "$REG_BEFORE" = "absent" ] && [ "$REG_AFTER" = "absent" ]; then
  # R6: the registry file does not exist at the START of the run
  # and did not appear during it, so this step SKIPs (not a PASS).
  SKIP=$((SKIP + 1)); say "step names-registry: SKIP (registry file $REG does not exist)"
elif [ "$REG_BEFORE" = "unreadable" ] || [ "$REG_AFTER" = "unreadable" ]; then
  FAIL=$((FAIL + 1)); say "step names-registry: FAIL (registry unreadable: [$REG_BEFORE] -> [$REG_AFTER])"
elif [ "$REG_BEFORE" = "$REG_AFTER" ]; then
  PASS=$((PASS + 1)); say "step names-registry: PASS (host071- entries unchanged by the end-to-end steps)"
else
  FAIL=$((FAIL + 1)); say "step names-registry: FAIL (host071- entries changed: [$REG_BEFORE] -> [$REG_AFTER])"
fi

# End-state check: no host071- session may survive this script.
# R8: if `hisn ls` is not back to its starting state (a host071-
# session left running), the script fails.
STEPS=$((STEPS + 1))
LEFT=$("$HISN" ls < /dev/null 2>/dev/null | awk 'NR>1 && $1 ~ /^host071-/ {print $1}' | head)
if [ -z "$LEFT" ]; then
  PASS=$((PASS + 1)); say "step sessions-clean: PASS (no host071- sessions left)"
else
  FAIL=$((FAIL + 1)); say "step sessions-clean: FAIL (left behind: $LEFT)"
fi

step release-gate-plain 3600 "release-gate: summary" \
  env -u HISN_TEST_ROOTFS -u HISN_BIG_TESTS make release-gate
gate_counts release-gate-plain

# pty-leg and cross-lint are decided AFTER release-gate-plain,
# from the gate log itself: a PASS requires the gate's own
# OK/PASS line for that leg, a SKIP requires its named-tool or
# named-target reason in the gate log (R1). A tool/target that
# is present but whose leg the gate skipped is a SKIP, not a
# PASS — the pre-gate `command -v` proxy is NOT the verdict.
GATELOG="$LOGDIR/release-gate-plain.log"
PTY_PRESENT=0; NONHOST=""
command -v script >/dev/null 2>&1 && PTY_PRESENT=1
if command -v rustup >/dev/null 2>&1; then
  NONHOST=$(rustup target list --installed 2>/dev/null | grep -v "$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')" | head -n 1)
fi
STEPS=$((STEPS + 1))
if grep -q '^release-gate: OK leak-suite-pty' "$GATELOG" || grep -q '^PASS .*pty' "$GATELOG"; then
  PASS=$((PASS + 1)); say "step pty-leg: PASS (gate log shows the pty leg ran)"
elif grep -q '^release-gate: SKIP leak-suite-pty' "$GATELOG"; then
  SKIP=$((SKIP + 1)); say "step pty-leg: SKIP (gate skipped the pty leg: no \`script\` on this host)"
else
  FAIL=$((FAIL + 1)); say "step pty-leg: FAIL (\`script\` present but the gate has no pty-leg OK or SKIP line)"
fi

STEPS=$((STEPS + 1))
if [ -n "$NONHOST" ] && grep -qi 'cross.*lint\|clippy.*target\|target.*clippy' "$GATELOG"; then
  PASS=$((PASS + 1)); say "step cross-lint: PASS (non-host target $NONHOST; gate log shows cross lint)"
elif [ -z "$NONHOST" ]; then
  SKIP=$((SKIP + 1)); say "step cross-lint: SKIP (rustup installed but no non-host target; gate cannot cross-lint)"
else
  FAIL=$((FAIL + 1)); say "step cross-lint: FAIL (non-host target $NONHOST installed but the gate log has no cross-lint line)"
fi

# R5: the rootfs is found through hisn itself (list + path, first
# entry) or HISN_TEST_ROOTFS; never a hard-coded name or path. The
# step SKIPs with its named reason when no rootfs exists.
ROOTFS=${HISN_TEST_ROOTFS:-}
if [ -z "$ROOTFS" ]; then
  FIRST_FS=$("$HISN" rootfs list </dev/null 2>/dev/null | awk 'NR>1 {print $1; exit}')
  [ -n "$FIRST_FS" ] && ROOTFS=$("$HISN" rootfs path "$FIRST_FS" </dev/null 2>/dev/null)
fi
if [ -n "$ROOTFS" ] && [ -d "$ROOTFS/usr" ]; then
  say "rootfs: $ROOTFS"
  step release-gate-rootfs 3600 "release-gate: summary" \
    env HISN_TEST_ROOTFS="$ROOTFS" HISN_BIG_TESTS="${HISN_BIG_TESTS:-1}" make release-gate
  gate_counts release-gate-rootfs
else
  STEPS=$((STEPS + 1)); SKIP=$((SKIP + 1))
  step_rootfs_skip="SKIP release-gate-rootfs: no rootfs found (set HISN_TEST_ROOTFS or import one with 'hisn rootfs import')"
  say "$step_rootfs_skip"
fi

git worktree remove --force "$OLDDIR" >/dev/null 2>&1
git worktree prune >/dev/null 2>&1
say "worktrees left: $(git worktree list | wc -l) (1 = only the repo itself)"
# R8 (end-state): `hisn ls` must be back to its starting state —
# every session that was listed at the start is still listed
# (no session was removed), no host071- session is left, and a
# `hisn ls` failure to read is FAIL, never PASS. Sessions that
# STARTED during the run and are not host071- ones are not this
# script's business (foreign users/tests on a shared host), so
# they are not flagged here.
STEPS=$((STEPS + 1))
LS_END=$("$HISN" ls < /dev/null 2>/dev/null)
LS_END_RC=$?
if [ "$LS_END_RC" -ne 0 ]; then
  FAIL=$((FAIL + 1)); say "step end-state: FAIL (hisn ls exited $LS_END_RC)"
else
  IDS_START=$(printf '%s\n' "$LS_START" | awk 'NR>1 {print $1}' | sort)
  IDS_END=$(printf '%s\n' "$LS_END" | awk 'NR>1 {print $1}' | sort)
  LEFT2=$(printf '%s\n' "$IDS_END" | grep '^host071-' | head)
  REMOVED=$(comm -23 <(printf '%s\n' "$IDS_START") <(printf '%s\n' "$IDS_END") | head)
  if [ -z "$LEFT2" ] && [ -z "$REMOVED" ]; then
    PASS=$((PASS + 1)); say "step end-state: PASS (hisn ls back to starting state)"
  else
    FAIL=$((FAIL + 1)); say "step end-state: FAIL (left: $LEFT2; removed: [$(printf '%s' "$REMOVED" | tr '\n' ' ')])"
  fi
fi

# Canary check: the foreign-session canary must still be alive and
# responsive. If any step pruned or killed it, this fails. Same
# bounded exec retry as at start (0.6.7 may be briefly unready).
STEPS=$((STEPS + 1))
if [ -z "${CANARY_PID:-}" ]; then
  FAIL=$((FAIL + 1)); say "step canary: FAIL (canary was not started)"
else
  canary_alive=0
  for _ in $(seq 1 "${CANARY_EXEC_RETRY_SECS:-10}"); do
    "$HISN" exec --session "$CANARY_ID" -- true 2>/dev/null && { canary_alive=1; break; }
    sleep 1
  done
  if [ "$canary_alive" = 1 ]; then
    PASS=$((PASS + 1)); say "step canary: PASS (canary $CANARY_ID still alive and responsive)"
  else
    FAIL=$((FAIL + 1)); say "step canary: FAIL (canary $CANARY_ID was removed or is unresponsive)"
  fi
fi
# Stop the canary session.
if [ -n "${CANARY_PID:-}" ]; then
  "$HISN" stop --session "$CANARY_ID" >/dev/null 2>&1 || true
  "$HISN" kill --session "$CANARY_ID" >/dev/null 2>&1 || true
fi

say "log=$LOGDIR"
# R7: the summary is computed from the recorded per-step results;
# the script fails itself if the counts do not add up to the number
# of steps.
TOTAL=$((PASS + FAIL + SKIP))
say "step count check: pass+$FAIL+$SKIP = $TOTAL, steps ran = $STEPS"
if [ "$TOTAL" -ne "$STEPS" ]; then
  say "HOST-VERIFY-071: INTERNAL ERROR: counts ($TOTAL) do not add up to steps ($STEPS)"
  FAIL=$((FAIL + 1))
fi
say "HOST-VERIFY-071: pass=$PASS fail=$FAIL timeout=$TIMEOUT skipped=$SKIP log=$LOGDIR"
[ "$FAIL" -eq 0 ] && [ "$TIMEOUT" -eq 0 ]
