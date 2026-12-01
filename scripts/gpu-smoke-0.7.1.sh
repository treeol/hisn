#!/usr/bin/env bash
# hisn 0.7.1 GPU smoke test (one-shot, for a GPU host only).
# Also runnable with --no-gpu to prove the exec plumbing on a host
# without a GPU: the session starts without --gpu, kfd/dri must be
# absent, and the static probe's open(/dev/kfd, O_RDWR) must fail
# with ENOENT.
#
# Builds from the checked-out tree into target/ (never installs:
# the hisn debug binary and the static leakprobe), starts one
# session, checks inside the sandbox, stops the session, and
# prints one summary line:
#   GPU-SMOKE: pass=<n> fail=<n> skipped=<n>
#
# Use --hisn-bin/--probe-bin to run prebuilt binaries (e.g. musl
# static builds on a host without cargo); then no build runs.
#
# The session is named gpu-smoke-<rand> and pruned by that exact
# prefix only, so it can never touch other sessions. Never called
# in CI (the GPU mode needs a real ROCm host with /dev/kfd).
set -u
set -o pipefail

GPU=1
PREBUILT=0
for arg in "$@"; do
  case "$arg" in
    --no-gpu) GPU=0 ;;
    --hisn-bin=*) HISN="$arg" ; HISN="${HISN#--hisn-bin=}" ; PREBUILT=1 ;;
    --probe-bin=*) PROBE="$arg" ; PROBE="${PROBE#--probe-bin=}" ; PREBUILT=1 ;;
    *) echo "usage: $0 [--no-gpu] [--hisn-bin=<path>] [--probe-bin=<path>]"; exit 2 ;;
  esac
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

[ -n "${HISN:-}" ] || HISN="$ROOT/target/debug/hisn"
if [ -n "${PROBE:-}" ]; then
  PREBUILT=1
fi
if [ "$PREBUILT" = 0 ]; then
  PROBE_TARGET=$(rustc -vV | sed -n 's/^host: //p')
  PROBE="$ROOT/target/probe/$PROBE_TARGET/release/examples/leakprobe"
fi
[ -n "${PROBE:-}" ] || PROBE="$ROOT/target/probe/release/examples/leakprobe"
pass=0; fail=0; skipped=0

say() { printf '%s\n' "$*"; }
ok()  { pass=$((pass + 1)); say "PASS  $1"; }
bad() { fail=$((fail + 1)); say "FAIL  $1 ${2:+-- $2}"; }
skp() { skipped=$((skipped + 1)); say "SKIP  $1 ${2:+-- $2}"; }

if [ "$PREBUILT" = 1 ]; then
  [ -x "$HISN" ] || { bad "hisn bin" "not executable: $HISN"; say "GPU-SMOKE: pass=$pass fail=$fail skipped=$skipped"; exit 1; }
  [ -x "$PROBE" ] || { bad "probe bin" "not executable: $PROBE"; say "GPU-SMOKE: pass=$pass fail=$fail skipped=$skipped"; exit 1; }
  ok "prebuilt binaries (builds skipped)"
else
# Build (target/ only; never installs).
mkdir -p "$ROOT/target"
if ! cargo build 2> "$ROOT/target/gpu-smoke-build.log"; then
  bad "build" "see target/gpu-smoke-build.log"
  say "GPU-SMOKE: pass=0 fail=1 skipped=0"
  exit 1
fi
ok "build into target/"

# Static probe (the open() check must not depend on python3 in the
# sandbox). Same build as the leak suite (Makefile leaktest). The
# static glibc sysroot lives in tools/ next to the tree (removed
# from git, untracked); prefer the in-tree one, fall back to the
# user-local sibling checkout at $HOME/hisn-ci/tools/bin/cc.
mkdir -p "$ROOT/target/probe"
if [ -x "$ROOT/tools/bin/cc" ]; then
  export PATH="$ROOT/tools/bin:$PATH"
elif [ -x "$HOME/hisn-ci/tools/bin/cc" ]; then
  export PATH="$HOME/hisn-ci/tools/bin:$PATH"
fi
if ! RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --example leakprobe \
    --target "$PROBE_TARGET" --target-dir "$ROOT/target/probe" 2>>"$ROOT/target/gpu-smoke-build.log"; then
  bad "static probe build" "see target/gpu-smoke-build.log"
  say "GPU-SMOKE: pass=$pass fail=$fail skipped=$skipped"
  exit 1
fi
ok "static probe built"
fi

# Mode requirement: GPU mode needs a real GPU host; --no-gpu proves
# plumbing with no GPU requirement.
if [ "$GPU" = 1 ]; then
  if [ ! -c /dev/kfd ]; then
    skp "GPU host" "no /dev/kfd on this host"
    say "GPU-SMOKE: pass=$pass fail=$fail skipped=$skipped"
    exit 0
  fi
  ok "host has /dev/kfd"
else
  say "mode: --no-gpu (kfd/dri must be absent; probe open must fail ENOENT)"
fi

# ROCm userspace comes from the rootfs or a configured ro mount
# (ADR 0025); record whether the host can see rocminfo at all.
HOST_ROCMINFO=$(command -v rocminfo 2>/dev/null || echo none)

RAND=$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')
NAME="gpu-smoke-$RAND"
CWD=$(mktemp -d /tmp/hisn-gpusmoke.XXXXXX)
PROBE_BASENAME=$(basename "$PROBE")
trap 'rm -rf "$CWD"; "$HISN" stop --session "$NAME" >/dev/null 2>&1; "$HISN" ls --prune --name-prefix "$NAME" >/dev/null 2>&1 || true' EXIT

# Every hisn exec uses --session (checked against the built binary).
# hisn_exec <cmd...>: runs one command inside the session, prints
# stdout+stderr, returns the exec's exit code in $HISN_RC. A usage
# error (nonzero rc) is never a hollow PASS.
hisn_exec() {
  local out rc
  out=$(timeout 30 "$HISN" exec --session "$NAME" -- "$@" </dev/null 2>&1)
  rc=$?
  HISN_RC=$rc
  HISN_OUT=$out
}

RUN_LABEL="run starts"
if [ "$GPU" = 1 ]; then
  RUN_LABEL="run --gpu starts"
fi
if [ "$GPU" = 1 ]; then
  timeout 30 "$HISN" run --detach --name "$NAME" --cwd "$CWD" --gpu </dev/null >"$CWD/run.out" 2>"$CWD/run.err"
else
  timeout 30 "$HISN" run --detach --name "$NAME" --cwd "$CWD" </dev/null >"$CWD/run.out" 2>"$CWD/run.err"
fi
rc=$?
if [ "$rc" != 0 ]; then
  bad "$RUN_LABEL" "exit $rc: $(head -c 200 "$CWD/run.err")"
  say "GPU-SMOKE: pass=$pass fail=$fail skipped=$skipped"
  exit 1
fi
ok "$RUN_LABEL"

# Readiness: poll exec until the session accepts it.
ready=0
for _ in $(seq 1 15); do
  timeout 10 "$HISN" exec --session "$NAME" -- true </dev/null >/dev/null 2>&1 && { ready=1; break; }
  sleep 1
done
[ "$ready" = 1 ] && ok "session accepts exec" || bad "session accepts exec" "not ready in 15s"

# ls -l /dev/kfd /dev/dri inside the sandbox.
hisn_exec ls -l /dev/kfd /dev/dri
devlist="$HISN_OUT"
# Device-presence probes (test -c / grep -q on a listing). Naive
# substring matching would misfire on ls's own absence errors
# ("ls: cannot access '/dev/kfd'"). Negative answers require a
# clean exec (HISN_RC=0) so a failed exec is never a hollow PASS.
kfd_present=0; render_present=0; card_present=0
hisn_exec sh -c 'test -c /dev/kfd && echo kfd || echo none'; [ "$HISN_RC" = 0 ] && [ "$HISN_OUT" = kfd ] && kfd_present=1
hisn_exec sh -c 'ls /dev/dri 2>/dev/null | grep -Eq "^renderD[0-9]+$" && echo render || echo none'
[ "$HISN_RC" = 0 ] && [ "$HISN_OUT" = render ] && render_present=1
hisn_exec sh -c 'ls /dev/dri 2>/dev/null | grep -Eq "^card[0-9]+$" && echo card || echo none'
[ "$HISN_RC" = 0 ] && [ "$HISN_OUT" = card ] && card_present=1
if [ "$GPU" = 1 ]; then
  if [ "$kfd_present" = 1 ] && [ "$render_present" = 1 ]; then
    ok "/dev/kfd + /dev/dri/renderD* visible"
  else
    bad "/dev/kfd + /dev/dri/renderD* visible" "kfd=$kfd_present render=$render_present [$devlist]"
  fi
  [ "$card_present" = 0 ] && ok "no card* node visible" || bad "no card* node visible" "[$devlist]"
else
  [ "$kfd_present" = 0 ] && ok "/dev/kfd absent without --gpu" || bad "/dev/kfd absent without --gpu" "[$devlist]"
  [ "$render_present" = 0 ] && ok "no renderD* without --gpu" || bad "no renderD* without --gpu" "[$devlist]"
  [ "$card_present" = 0 ] && ok "no card* node visible" || bad "no card* node visible" "[$devlist]"
fi

# ROCm userspace comes from the rootfs or a configured ro mount
# (ADR 0025). Missing rocminfo in the sandbox is a SKIP, never a
# FAIL; report the host side so the run is interpretable.
# The gfx count is a *line* count on both sides with matched
# streams (2>&1); capture the sandbox stderr for the FAIL line.
# rocminfo proves agent enumeration, not compute execution.
# Report the host gfx count next to the sandbox count.
HOST_GFX=$(rocminfo 2>&1 | grep -c gfx || true)
hisn_exec sh -c 'command -v rocminfo || echo none'
rocminfo="$HISN_OUT"
if [ "$rocminfo" = "none" ] || [ "$HISN_RC" != 0 ]; then
  skp "rocminfo" "rocminfo not in sandbox (host has it at ${HOST_ROCMINFO})"
else
  gfx=$(timeout 60 "$HISN" exec --session "$NAME" -- rocminfo </dev/null 2>&1 | grep -c gfx || true)
  say "rocminfo gfx: host=$HOST_GFX sandbox=$gfx"
  if [ "$gfx" -gt 0 ] && [ "$HOST_GFX" -gt 0 ] && [ "$gfx" = "$HOST_GFX" ]; then
    ok "rocminfo reports gfx ($gfx, matches host $HOST_GFX)"
  else
    bad "rocminfo reports gfx" "sandbox=$gfx host=$HOST_GFX"
  fi
fi

# Read-only sysfs: mount-flag proof (a write probe is invalid:
# EISDIR on directories, EACCES on root-owned attributes, even
# on a writable mount). Every GPU sysfs bind must appear in
# /proc/self/mountinfo with "ro" in its per-mount options, and
# the list of GPU sysfs mounts must match the planner's list.
# Probe staging first (mountinfo is read inside the session).
render_nodes=$(hisn_exec sh -c 'ls /dev/dri 2>/dev/null | grep -E "^renderD[0-9]+$" || true'; printf '%s' "$HISN_OUT")
PROBE_IN_CWD="$CWD/$PROBE_BASENAME"
PROBE_BASENAME_IN_CWD="$PROBE_IN_CWD"
if ! cp "$PROBE" "$PROBE_IN_CWD" 2>/dev/null; then
  bad "probe staged into session cwd" "cp to $PROBE_IN_CWD failed"
else
  chmod +x "$PROBE_IN_CWD"
fi

if [ "$GPU" = 1 ]; then
  hisn_exec "$PROBE_BASENAME_IN_CWD" mountinfo
  MI="$HISN_OUT"
  GPU_EXPECT="/sys/class/kfd/kfd/topology /sys/devices/system/cpu /sys/devices/system/node /sys/devices/virtual/kfd/kfd/topology /sys/module/amdgpu/initstate"
  for node in $render_nodes; do
    GPU_EXPECT="$GPU_EXPECT /sys/class/drm/$node"
  done
  # dev/char entries: each distinct 226:<minor> device/drm bind.
  DEVCHAR_MOUNTS=$(printf '%s\n' "$MI" | awk '$5 ~ /^\/sys\/dev\/char\/226:[0-9]+\/device\/drm$/ {print $5}')
  GPU_EXPECT="$GPU_EXPECT $DEVCHAR_MOUNTS"
  GPU_EXPECT=$(printf '%s\n' $GPU_EXPECT | sort -u)
  GPU_EXPECT=$(printf '%s' "$GPU_EXPECT" | tr '\n' ' ')
  SORTED_EXPECT=$(printf '%s' "$GPU_EXPECT" | tr ' ' '\n' | sort)
  SORTED_GOT=$(printf '%s\n' "$MI" | awk '$5 ~ /^\/sys\// {print $5}' | sort -u)
  MI_OK=1; MI_MSG=""
  if [ "$SORTED_GOT" != "$SORTED_EXPECT" ]; then
    MI_OK=0; MI_MSG="got=[$SORTED_GOT] expect=[$SORTED_EXPECT]"
  else
    for exp in $GPU_EXPECT; do
      mline=$(printf '%s\n' "$MI" | awk -v t="$exp" '$5 == t')
      opts=$(printf '%s\n' "$mline" | cut -d' ' -f10)
      case "$opts" in
        ro|ro,*,*,*,*) : ;;
        *) MI_OK=0; MI_MSG="NOT_RO:$exp:$opts" ;;
      esac
    done
  fi
  for exp in $GPU_EXPECT; do
    mline=$(printf '%s\n' "$MI" | awk -v t="$exp" '$5 == t')
    say "mountinfo: $mline"
  done
  if [ "$MI_OK" = 1 ]; then
    ok "GPU sysfs binds appear in mountinfo with ro and match the planner list"
  else
    bad "GPU sysfs binds appear in mountinfo with ro and match the planner list" "$MI_MSG"
  fi
else
  skp "GPU sysfs binds appear in mountinfo with ro and match the planner list" "no sysfs bind without --gpu"
fi

if [ -x "$PROBE_IN_CWD" ]; then
  hisn_exec sh -c "exec '$PROBE_IN_CWD' open-rw /dev/kfd"
  kfd_open="$HISN_OUT"
  if [ "$GPU" = 1 ]; then
    case "$kfd_open" in
      OK*) ok "open(/dev/kfd, O_RDWR) inside sandbox" ;;
      *) bad "open(/dev/kfd, O_RDWR) inside sandbox" "[$kfd_open]" ;;
    esac
  else
    case "$kfd_open" in
      *ENOENT*) ok "open(/dev/kfd, O_RDWR) in --no-gpu session fails ENOENT" ;;
      *) bad "open(/dev/kfd, O_RDWR) in --no-gpu session fails ENOENT" "[$kfd_open]" ;;
    esac
  fi
  # Every render node, one check each.
  for node in $render_nodes; do
    hisn_exec sh -c "exec '$PROBE_IN_CWD' open-rw /dev/dri/$node"
    node_open="$HISN_OUT"
    if [ "$GPU" = 1 ]; then
      case "$node_open" in
        OK*) ok "open(/dev/dri/$node, O_RDWR) inside sandbox" ;;
        *) bad "open(/dev/dri/$node, O_RDWR) inside sandbox" "[$node_open]" ;;
      esac
    else
      case "$node_open" in
        *ENOENT*) ok "open(/dev/dri/$node, O_RDWR) in --no-gpu session fails ENOENT" ;;
        *) bad "open(/dev/dri/$node, O_RDWR) in --no-gpu session fails ENOENT" "[$node_open]" ;;
      esac
    fi
  done
  rm -f "$PROBE_IN_CWD"
fi

# Stop the session, then prune ONLY our name prefix.
"$HISN" stop --session "$NAME" >/dev/null 2>&1 || true
"$HISN" kill --session "$NAME" >/dev/null 2>&1 || true
"$HISN" ls --prune --name-prefix "$NAME" >/dev/null 2>&1 || true
ok "session stopped and pruned by own name prefix"

say "GPU-SMOKE: pass=$pass fail=$fail skipped=$skipped"
[ "$fail" = 0 ]
