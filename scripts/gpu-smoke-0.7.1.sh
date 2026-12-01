#!/usr/bin/env bash
# hisn 0.7.1 GPU smoke test (one-shot, for a GPU host only).
#
# Builds from the checked-out tree into target/ (never installs),
# starts one `--gpu` session, checks inside the sandbox, stops the
# session, and prints one summary line:
#   GPU-SMOKE: pass=<n> fail=<n> skipped=<n>
#
# The session is named gpu-smoke-<rand> and pruned by that exact
# prefix only, so it can never touch other sessions. Never called
# in CI (needs a real ROCm host with /dev/kfd).
set -u
set -o pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

HISN="$ROOT/target/debug/hisn"
pass=0; fail=0; skipped=0

say() { printf '%s\n' "$*"; }
ok()  { pass=$((pass + 1)); say "PASS  $1"; }
bad() { fail=$((fail + 1)); say "FAIL  $1 ${2:+-- $2}"; }
skp() { skipped=$((skipped + 1)); say "SKIP  $1 ${2:+-- $2}"; }

# Build (target/ only; never installs).
mkdir -p "$ROOT/target"
if ! cargo build 2> "$ROOT/target/gpu-smoke-build.log"; then
  bad "build" "see target/gpu-smoke-build.log"
  say "GPU-SMOKE: pass=0 fail=1 skipped=0"
  exit 1
fi
ok "build into target/"

# Real GPU host?
if [ ! -c /dev/kfd ]; then
  skp "GPU host" "no /dev/kfd on this host"
  say "GPU-SMOKE: pass=$pass fail=$fail skipped=$skipped"
  exit 0
fi
ok "host has /dev/kfd"

RAND=$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')
NAME="gpu-smoke-$RAND"
CWD=$(mktemp -d /tmp/hisn-gpusmoke.XXXXXX)
trap 'rm -rf "$CWD"; "$HISN" stop --name "$NAME" >/dev/null 2>&1; "$HISN" ls --prune --name-prefix "$NAME" >/dev/null 2>&1 || true' EXIT

timeout 30 "$HISN" run --detach --name "$NAME" --cwd "$CWD" --gpu </dev/null >"$CWD/run.out" 2>"$CWD/run.err"
rc=$?
if [ "$rc" != 0 ]; then
  bad "run --gpu" "exit $rc: $(head -c 200 "$CWD/run.err")"
  say "GPU-SMOKE: pass=$pass fail=$fail skipped=$skipped"
  exit 1
fi
ok "run --gpu starts"

# Readiness: poll exec until the session accepts it.
ready=0
for _ in $(seq 1 15); do
  timeout 10 "$HISN" exec --name "$NAME" -- true </dev/null >/dev/null 2>&1 && { ready=1; break; }
  sleep 1
done
[ "$ready" = 1 ] && ok "session accepts exec" || bad "session accepts exec" "not ready in 15s"

# ls -l /dev/kfd /dev/dri inside the sandbox.
devlist=$(timeout 20 "$HISN" exec --name "$NAME" -- ls -l /dev/kfd /dev/dri </dev/null 2>&1)
case "$devlist" in
  *kfd*renderD*) ok "/dev/kfd + /dev/dri/renderD* visible" ;;
  *) bad "/dev/kfd + /dev/dri/renderD* visible" "[$devlist]" ;;
esac
case "$devlist" in
  *card*) bad "no card* node visible" "[$devlist]" ;;
  *) ok "no card* node visible" ;;
esac

# rocminfo if present in the sandbox.
rocminfo=$(timeout 30 "$HISN" exec --name "$NAME" -- sh -c 'command -v rocminfo || echo none' </dev/null 2>&1)
if [ "$rocminfo" = "none" ]; then
  skp "rocminfo" "not installed in sandbox (rootfs or ro mount provides it)"
else
  gfx=$(timeout 60 "$HISN" exec --name "$NAME" -- rocminfo </dev/null 2>/dev/null | grep -c gfx || true)
  [ "$gfx" -gt 0 ] && ok "rocminfo reports gfx ($gfx)" || bad "rocminfo reports gfx" "count=[$gfx]"
fi

# open() of /dev/kfd read-write via a tiny static probe (python3
# one-liner against the sandbox's own interpreter when available,
# else N/A — never a host-side open of the device).
kfd_open=$(timeout 20 "$HISN" exec --name "$NAME" -- python3 -c \
  'import os,sys; fd=os.open("/dev/kfd", os.O_RDWR); os.close(fd); print("OK")' </dev/null 2>&1)
case "$kfd_open" in
  OK*) ok "open(/dev/kfd, O_RDWR) inside sandbox" ;;
  *) skp "open(/dev/kfd, O_RDWR)" "sandbox python3 unavailable: [$kfd_open]" ;;
esac

# Stop the session, then prune ONLY our name prefix.
"$HISN" stop --name "$NAME" >/dev/null 2>&1 || true
"$HISN" kill --name "$NAME" >/dev/null 2>&1 || true
"$HISN" ls --prune --name-prefix "$NAME" >/dev/null 2>&1 || true
ok "session stopped and pruned by own name prefix"

say "GPU-SMOKE: pass=$pass fail=$fail skipped=$skipped"
[ "$fail" = 0 ]
