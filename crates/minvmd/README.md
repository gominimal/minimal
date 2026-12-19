# minvmd

`minvmd` boots a Linux microVM with libkrun and bridges a host UNIX socket to
the `minimald` inside it over vsock. The `min` CLI talks to that socket as it
would to a native `minimald`. libkrun uses Hypervisor.framework on macOS and
KVM on Linux.

## How the guest boots

The guest boots from three files:

- The kernel is the `virtio-kernel` output of `.minimal/minimal.toml`, an
  uncompressed `Image`. `minvmd` loads it with `KernelFormat::Raw`, so
  libkrun does not spend boot time decompressing it.
- The initramfs is `minimald`, built as a static musl binary and packed as
  `/init` by `scripts/build-initramfs.sh`. `minimald` runs as pid 1.
- The rootfs is the `minvmd-rootfs` output, a generic ext4 image with no
  Minimal binaries in it. `minvmd` attaches it as `/dev/vda` with
  `krun_add_disk2`.

The kernel command line starts with `console=hvc0 ipv6.disable=1`. It has
no `root=` or `init=`, because the root is the initramfs. `minimald` as pid 1
mounts `/dev`, because the kernel does not mount it for an initramfs root.
It then mounts the rootfs, `chroot`s into it, and writes `READY` to vsock
port 7350. `minvmd boot` prints `vm-up` when it reads that marker.

Box state lives on a separate writable ext4 volume, `/dev/vdb`, which the
guest formats on first boot and mounts at `/var/lib/minimal`.

`minimald` in the guest serves SSH directly on the bridged vsock port. This
needs libkrun 1.19.0 or later, because the vsock device in 1.18.1 can stall a
session.

## Running it

Use the `just` recipes. They build in the right order and set the
`MINVMD_*` variables and the longer boot timeouts. `just --list` describes
each one.

| Recipe | What it does |
|---|---|
| `just up` (macOS), `just up-kvm` (Linux) | Builds everything and starts a VM-backed stack. |
| `just test-vm` | Runs the VM integration tests, `crates/minvmd/tests/*_integration.rs`. |
| `just e2e` | Runs `scripts/session-e2e.sh` against the VM-backed daemon. |
| `just test-lifecycle` | Proves `minvmd run --detach`, `status` and `stop`. |
| `just reap` | Kills every VM and proxy process started from this checkout, running ones included. `scripts/reap-vms.sh --vm <NAME>` kills one named VM's. |

The integration tests are `#[ignore]` and also skip themselves unless
`MINVMD_E2E=1`. They need `MINVMD_KERNEL_PATH`, `MINVMD_ROOTFS_PATH` and
`MINVMD_INITRAMFS`. `just test-vm` sets all of these.

To boot one VM by hand:

```sh
just artifacts initramfs minvmd-build
export MINVMD_KERNEL_PATH="$PWD/.scratch/vmlinuz"
export MINVMD_ROOTFS_PATH="$PWD/.scratch/rootfs.img"
export MINVMD_INITRAMFS="$PWD/.scratch/initramfs.cpio"
export MINVMD_READY_TIMEOUT_SECS=150   # a cold boot can pass the 60 s default
target/debug/minvmd boot --foreground </dev/null                        # macOS
target/"$(uname -m)"-unknown-linux-musl/debug/minvmd boot --foreground </dev/null   # Linux
```

`scripts/bench-minvmd-boot.sh` times boot to `READY` over several runs with
the same three path variables set.

## Host requirements and quirks

- On macOS, install libkrun with `brew install slp/krun/libkrun`. On Linux,
  `just minvmd-build` builds a static libkrun from the vendored pin.
- Without libkrun, `build.rs` builds a stub whose commands fail at run time.
  `MINVMD_REQUIRE_LIBKRUN` turns a missing libkrun into a build error.
- On macOS the binary needs the hypervisor entitlement
  (`minvmd.entitlements`). `codesign` must be the last step that touches
  it, because any later cargo call that relinks `minvmd` removes the
  signature and `krun_start_enter` then fails with `EINVAL`. The recipes
  sign last.
- On Linux the user needs write access to `/dev/kvm` through membership in
  the `kvm` group. `sg kvm -c '<command>'` uses a new membership without a
  new login.
- `just artifacts` fetches the kernel and rootfs on either OS.
  `scripts/fetch-artifact.sh` and `scripts/fetch-libkrun.sh` fetch the same
  packages through `mip` and run only on Linux, because package
  materialization runs only there. On macOS use `just artifacts`.
- `minvmd boot` does not write `minvmd.toml`, so `minvmd status` and
  `minvmd stop` report no VM while a `boot` VM runs. Use `minvmd run` for the
  managed lifecycle. To end a `boot` VM, kill the `boot` process and its
  `__krun-vmm` child, or run `just reap`.

## Guest telemetry

The guest daemon does not export telemetry over the guest's network. Three
parts carry its records to the host's collector:

- In the guest, `minimald::telemetry_forward` reads the lines `mlog` queues
  when `MINIMAL_OTEL_FORWARD=vsock:7353` is set. It writes them to CID 2,
  port 7353, as frames of a 4-byte big-endian length and one OTLP-JSON line.
- On the host, `minvmd::guest_telemetry` receives them. `minvmd run` binds
  `guest-telemetry.sock` beside the control socket only when the host's
  telemetry is on, and the VMM child registers it for port 7353. The module
  documentation lists the checks, the stamps, the rate limit and the
  per-VM spool.
- `mlog::otel::forward_request` sends each batch to the host's endpoint for
  that signal, under the host's switches and headers.

`telemetry::guest_env` builds the guest's settings for the kernel command
line. They include the on and off switches, the filter, the forward port and
`TRACEPARENT`, and never an endpoint, a header or a resource attribute.

`minvmd boot` never binds the receiver. Without a receiver the guest gets no
forward port and both of its exporters are set to `none`, so it sends
nothing.

A stop delivers the guest's last records in this order:

1. `minvmd stop` sends Shutdown. Before the guest acknowledges, it flushes
   its telemetry for at most 1.5 s (`CLEAN_STOP_TELEMETRY_FLUSH` in
   `minimald`) and quiesces its state volume.
2. `minvmd stop` waits up to 3 s (`GUEST_POWEROFF_GRACE`) for the guest to
   power the VM off by itself, so the guest's exit path can send the
   Shutdown span and drain its sender. Then it sends SIGTERM to the VMM.
3. When the VMM exits, the supervisor drains the receiver and its forward
   queue for up to 2 s (`DRAIN_AT_EXIT`).

Guest spans carry the guest clock. That clock follows the host's only to
within 80 ms (`CLOCK_STEP_THRESHOLD_NS` in `minimald::guest`) plus drift, so
a guest span under a host span can appear to start before its parent.

`tests/otel_vsock_integration.rs` covers this path end to end and runs
under `just test-vm`.
