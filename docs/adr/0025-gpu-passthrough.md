# ADR 0025 — ROCm GPU passthrough

Status: accepted (2026-12-01)
Context: docs/plans/0.7.1-gpu.md

## Decision

hisn 0.7.1 adds opt-in ROCm GPU passthrough: a session may expose
`/dev/kfd` and `/dev/dri/renderD*` render nodes to the sandbox
(`[gpu] enabled = true` in a profile, or `--gpu` /
`--gpu-node renderD128` on the CLI). GPU is off by default and the
no-GPU path is byte-identical to 0.7.0.

## What is exposed, and why only render nodes

- **`/dev/kfd`** (the HSA/ROCm kernel interface) and the selected
  **`/dev/dri/renderD*`** render nodes, bound with the same names
  into the sandbox `/dev`. The 0.7.0 `/dev` setup (private tmpfs +
  six baseline `BindDevice` nodes) is unchanged in shape; GPU adds
  its devices to that same tmpfs, exactly those names, nothing else.
- **Never `/dev/dri/card*`.** Card nodes are modesetting (DRM
  master): they allow display configuration, framebuffer
  `mmap`/`ioctl` paths, and connector control that render/compute
  never needs. Render nodes carry compute-only GEM/PRIME/syncobj
  paths. Exposing a card node would grant KMS surface for zero
  compute benefit.
- **Never the whole `/dev/dri`.** Only the render nodes named (or,
  by default, all `renderD*` present) are bound. `controlD*`,
  `card*` and any future node type never enter the sandbox.
- Node names are bare `^renderD[0-9]+$` — no path component can be
  smuggled into a device bind (a `../` name is a validation error,
  and the mount planner itself rejects any name that is not `kfd`
  or `dri/renderD<digits>`, as defence in depth).

## Fail-closed

If GPU is requested and any check fails, the session does not start:
exit 125, error code `E_GPU_UNAVAILABLE` naming the failed step.
The checks run host-side, before the session dir and name registry
entry exist, in this order, each a named step in the error:

1. `kfd-exists` — `/dev/kfd` exists and is a character device;
2. `render-node-exists` — each requested renderD node exists and is a
   character device (an explicitly named absent node is an error,
   never silently dropped; the default enumeration requires at
   least one renderD*);
3. `kfd-access` / `render-node-access` — the calling user can open
   each read-write (`access(R_OK|W_OK)` — never group names).

GPU is never silently degraded: no GPU, no session.

## seccomp / Landlock

No seccomp or Landlock change. The seccomp filter does not restrict
`ioctl` per-device (the same ioctl surface `tiocsti` already
reaches through the baseline devices), and the Landlock rules
already cover `/dev` by hierarchy, so the newly bound nodes are
usable without widening any filter. If that ever stops being true,
the rule is: allow the needed ioctls only on these device paths,
never globally — otherwise stop and report, do not widen.

## Groups and the user namespace

In the unprivileged user namespace the host supplementary groups
still apply to permission checks but show as unmapped
(`getgroups()` shows `65534`). Group *mapping* is not added: the
host-side `access()` check uses the real uid/gid and the kernel's
own group resolution, so a user whose access comes only from a
supplementary group (e.g. `render`/`video`) passes the host check
and keeps that access inside the sandbox too, even though the group
appears unmapped. No new capabilities, no setuid, and `no_new_privs`
is unchanged.

## Why ROCm only (0.7.1)

The GPU plumbing (fail-closed checks, node selection, bind) is
vendor-neutral, but 0.7.1 pins `vendor = "rocm"` as the only accepted
value. NVIDIA's `nvidia`/`nvidia_*` device nodes and their
userspace protocol differ (different node family, NVML, modeset
interactions), and validating that surface is work that should not
block the ROCm path. Adding another vendor later is a config
validation change plus the corresponding device-name grammar, not
an architecture change.

## ROCm userspace is not shipped

hisn exposes the device nodes only. ROCm userspace (`libhsa-runtime`,
`rocminfo`, …) comes from the session rootfs or a read-only mount the
user configures. A GPU-enabled session also exposes a narrow,
read-only sysfs view (Block 3, verdict b, as diagnosed by strace on
the GPU host):

- the kfd topology tree only
  (`/sys/devices/virtual/kfd/kfd/topology`, at both its real path and
  its `/sys/class/kfd` spelling),
- the CPU cache topology (`/sys/devices/system/cpu` and
  `/sys/devices/system/node`: the `node/<n>/cpu<N>/cache` subtrees
  libhsakmt reads),
- per-node `/sys/class/drm/renderD*` entries (their PCI dir is
  validated when the node is resolved, but is never separately
  bound),
- and the per-node `/sys/dev/char/<major>:<minor>/device/drm`
  mapping that libdrm opens to resolve `/dev/dri/renderD<N>`.

The `proc/` subtree that lists host PIDs using KFD, the whole
`/sys/devices/virtual/kfd`, `/sys/bus/pci`, the module `version`
file, and the full CPU/node trees are never bound. There is no
`/sys` at all outside the binds (an empty tmpfs). The smoke
script reports whether `rocminfo` is present in the sandbox and
its gfx line count. The read-only proof is a mount-flag proof:
a write probe would lie (`EISDIR` on directories, `EACCES` on
root-owned attributes, even on a writable mount), so the leak
case and the smoke script assert that every GPU sysfs bind
appears in `/proc/self/mountinfo` with `ro` in its per-mount
options, and that the list of GPU sysfs mounts matches the
planner's list exactly.

**Read-only sysfs `card*` entries (accepted for 0.7.1).** The
`/sys/dev/char/<major>:<minor>/device/drm` bind is the GPU's
`<pci>/drm` subtree, and that subtree contains `card*`, `controlD*`
and connector/EDID attributes. With `--gpu`, the sandbox can
*read* them read-only — because the bind is read-only and because
sysfs is a single mount, a non-recursive bind still exposes every
subdirectory of the bound directory; this is not a file-level
filter. No `/dev/dri/card*` *device node* is ever bound: the
never-`card*` rule covers device nodes (KMS ioctls, framebuffer
`mmap`, connector control), and the sysfs entries carry no such
authority — they are kernel attribute files (link state, EDID,
power). The two rules are deliberately different, and this
distinction is worth revisiting if a device node class can ever be
reached through sysfs attributes alone.

## Accepted new reach

A GPU-enabled session's processes can issue the amdkfd/amdgpu ioctl
surface through `/dev/kfd` and the render nodes — queue, SVM,
command-submission, PRIME/dma-buf, syncobj paths. That is a
deliberate, opt-in widening of the kernel attack surface, reported
as the `kernel-surface` risk label (`gpu:rocm`). It also shares the
host GPU with other sessions and the host desktop: GPU hangs, VRAM
exhaustion and cross-context timing channels are not mitigated by
mount scoping, and cgroup v2 limits do not bound GPU VRAM. `/dev/kfd`
is host-wide — a session with only `--gpu-node renderD128` still
sees the single host `/dev/kfd` — so per-GPU isolation is out of
scope for 0.7.1.
