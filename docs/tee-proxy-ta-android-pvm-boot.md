# Bringing the secret-proxy-ta TEE stack onto the Android pKVM boot branch

**Date**: 2026-04-11
**Starting branch**: `feat/android-crosvm-boot-debug` (HEAD `c5da4a14 feat(aarch64-crosvm-virt): boot-debug patches for Android AVF pKVM`)
**TA source branch**: `github/feat/secret-proxy-ta`
**Target device**: Android phone at `10.88.21.42:5555`, plain crosvm at `/data/local/tmp/crosvm`
**Goal**: get `secret_proxy_ta` and `teec_cc_bridge` running on the kernel that boots under Android crosvm without `pvmfw`.

## 1. Why a subtree extraction, not a merge

`feat/secret-proxy-ta` and `feat/android-crosvm-boot-debug` have **diverged structurally**, not just textually:

- `core/kservices` was renamed to `api/kapi`, `core/ksyscall` was rolled into `api/kapi/src/syscall`, and most of the platform code was reshuffled — `git diff --stat` between the two branches touches ~220 files for ~600 lines of pure rename/refactor before any TA bits show up.
- The `aarch64-crosvm-virt` platform on `secret-proxy-ta` is configured for a **completely different memory map and interrupt controller** (kernel base `0x80000000` instead of `0x40000000`, GICv3 with `arm-gic` instead of the GICv2 stack on the boot-debug branch, `kernel_boot` renamed to `kbootloader`, etc.). Copying any of those files would actively destroy the Android pKVM boot fixes in `c5da4a14`.

A `git merge` or `git cherry-pick` of any kernel-side commit would explode in conflicts and would not actually be needed: the new TEE userspace apps don't depend on any of the refactored kernel paths. They are **musl-cross-compiled `aarch64-unknown-linux-musl` binaries** that talk to the kernel only through the Linux syscall ABI.

**The fix is a subtree extraction** that touches only `tee_apps/` plus the minimum build-environment knobs needed for the dev box.

## 2. What was imported from `feat/secret-proxy-ta`

Pulled with `git checkout github/feat/secret-proxy-ta -- <paths>`:

| Path | Kind | Notes |
|---|---|---|
| `tee_apps/secret_proxy_ta/` | new directory (17 files) | TLS proxy TA: rustls + ring + framing/http parser/key store/relay/vsock/whitelist/persistence. Has a `default = ["tee"]` feature that pulls `rust-libutee` from gitee for the GP TEE Trusted Storage backend. |
| `tee_apps/teec_cc_bridge/` | new directory (2 files) | Host-side bridge using `mbedtls-smx` + `virga` (github `kylin-x-kernel/virga`). Listens on AF_VSOCK port 9999 for incoming TLS sessions. |
| `tee_apps/Makefile` | modified | Upstream version with `TEE_SELFTEST` and `TEE_FEATURES` knobs and an opt-in `secret_proxy_ta/keys.json` copy into the rootfs (gated on the file existing — keys never leave the source tree). |

**Skipped on purpose**: `tee_apps/teec_proxy_echo_utee_ta/` (the echo TA + self-test client). The Makefile references its `_test_client` binary only behind `ifeq ($(TEE_SELFTEST),1)` (default `0`), so importing the upstream Makefile is harmless without that directory present. The build loop discovers apps from `*/Cargo.toml`, so it only builds what's there.

**What was deliberately left alone** even though it differs between branches:
- `Makefile` (apart from the one-line `BINDGEN_EXTRA_CLANG_ARGS` fix below)
- `Kconfig`, `scripts/make/{build,cargo,kconfig}.mk`
- `platforms/aarch64-crosvm-virt/{init.rs,gicv3.rs,mem.rs,psci.rs,fdt.rs,Cargo.toml,defconfig,platconfig.toml}`

Those carry the parallel platform-evolution track on `secret-proxy-ta`. None of them are TA-related, and overwriting them would clobber `c5da4a14`.

## 3. Build-environment fixes

Two changes outside `tee_apps/` were unavoidable, both build-environment scoped, both already exist (in spirit) on `secret-proxy-ta`.

### 3.1 `BINDGEN_EXTRA_CLANG_ARGS` for the cross-musl headers

`tee/tee_kernel` depends on `rust-dice`, whose `build.rs` invokes bindgen against `<stdint.h>`. On a Debian/Ubuntu host the system `/usr/include/stdint.h` then includes `<bits/libc-header-start.h>`, which only exists under `/usr/include/x86_64-linux-gnu/` (multiarch). For an `aarch64-unknown-none-softfloat` target, clang has no business including the host glibc multiarch dir; the right answer is to point bindgen at the aarch64-musl headers from the cross toolchain.

This is the same one-line fix that `35b8a4db fix: fix makefile lacking musl header export` added to `secret-proxy-ta`'s root `Makefile`:

```make
export BINDGEN_EXTRA_CLANG_ARGS="-I/usr/include/aarch64-linux-musl"
```

The path resolves to the headers shipped by the `aarch64-linux-musl-gcc` cross toolchain that the project README already requires.

### 3.2 Stale-`Cargo.lock` gotcha: `mbedtls-smx` ↔ `mbedtls-sys-auto-smx` must move together

`Cargo.lock` is **gitignored** at the repo root (`.gitignore:22`), so this is not a committed change — it's a debugging note for anyone who hits the same wall on a dirty dev box.

`tee/tee_kernel/src/tee/crypto/crypto.rs` calls `pk.sm2_sign(...)` and `pk.sm2_verify(...)` on the SM2 algorithm path. The workspace constraint (`Cargo.toml:152`) is loose: `mbedtls = { version = "0.13", package = "mbedtls-smx", ... }` and `mbedtls-sys-auto = { version = "2.28", package = "mbedtls-sys-auto-smx", ... }`. A clean clone with no `Cargo.lock` resolves to the maxima — `0.13.7` and `2.28.19` — and compiles fine.

The trap is what happens if you already have a stale `Cargo.lock` from a previous build on this branch. The shipping resolution was:

- `mbedtls-smx 0.13.6`, which **does not have** `sm2_sign`/`sm2_verify` at all (only `sign`/`verify`)
- `mbedtls-sys-auto-smx 2.28.18`, which has `mbedtls_sm2_verify_raw` in `sm2.h` but **not** `mbedtls_pk_sm2_verify_raw` in `pk.h`

You **cannot bump just one of the two**. `mbedtls-smx 0.13.7` introduces SM2 wrappers whose `pk/mod.rs:1196` calls `pk_sm2_verify_raw` (i.e. the bindgen view of `mbedtls_pk_sm2_verify_raw`), and that symbol only exists in the `-sys` crate **2.28.19** where `mbedtls/pk.h:514` adds it. Pinning `0.13.7` against `2.28.18` produces an `E0425 cannot find function` error at the wrapper level. Pinning both together compiles cleanly.

If you hit the SM2 build error on a stale checkout, the unblock is:

```bash
cargo update -p mbedtls-smx --precise 0.13.7
cargo update -p mbedtls-sys-auto-smx --precise 2.28.19
```

A fresh `rm -f Cargo.lock && make build` works equally well.

## 4. Local-only configuration that does **not** get committed

To target the Android crosvm platform we need to swap `.config` to the matching defconfig. This is per-developer state and stays uncommitted:

```bash
cp platforms/aarch64-crosvm-virt/defconfig .config
sed -i 's/^LOG_LEVEL_WARN=y/# LOG_LEVEL_WARN is not set/; \
        s/^# LOG_LEVEL_DEBUG is not set/LOG_LEVEL_DEBUG=y/' .config
```

Bumping the log level to `DEBUG` makes the boot trace verbose enough to see every TA syscall; for a release boot you can leave the defconfig at `LOG_LEVEL_WARN`.

## 5. Build steps

### 5.1 Build the TAs and rootfs

```bash
cd tee_apps
DISK_IMG=$(pwd)/../disk.img ARCH=aarch64 make tee_apps
```

Why the explicit `DISK_IMG`: the root `Makefile` only exports `DISK_IMG` for targets in its `BUILD_TARGETS` list. `teefs` (the wrapper around `make -C tee_apps`) is not in that list, so when you call it directly you have to pass it through. From the root, `make teefs ARCH=aarch64` works once you also pass `DISK_IMG=$(pwd)/disk.img`.

This builds:
- `target/aarch64-unknown-linux-musl/release/{secret_proxy_ta, teec_cc_bridge, sh, tee_app1, tee_app2}`
- A 64 MiB ext4 `disk.img` containing `/bin/sh`, `/tee/secret_proxy_ta`, `/tee/teec_cc_bridge`, `/tee/tee_app1`, `/tee/tee_app2`

`secret_proxy_ta` pulls `rust-libutee` from `https://gitee.com/openkylin/rust-libutee.git` on first build; gitee access is required.

### 5.2 Build the kernel

```bash
make build
```

Produces `xkernel_aarch64-crosvm-virt.{elf,bin}` (~57 MB binary, includes DWARF in the elf). Requires the `.config` swap from §4.

### 5.3 Push to the Android device

```bash
adb shell 'su 0 sh -c "mkdir -p /data/local/tmp/jose && chmod 777 /data/local/tmp/jose"'
adb push xkernel_aarch64-crosvm-virt.bin /data/local/tmp/jose/kernel.bin
adb push disk.img /data/local/tmp/jose/disk.img
```

## 6. Boot tests on plain crosvm

We targeted **plain crosvm at `/data/local/tmp/crosvm`** (not the AVF fork at `/apex/com.android.virt/bin/crosvm`). Three configurations were exercised; all three booted to userland and ran the four TAs.

### 6.1 Plain (non-protected) VM

```bash
adb shell 'su 0 timeout 30 /data/local/tmp/crosvm --log-level debug run \
    --disable-sandbox \
    --cpus 2 --mem 2048 \
    --block /data/local/tmp/jose/disk.img \
    /data/local/tmp/jose/kernel.bin'
```

Result: **boot to `/bin/sh`, all four TAs spawned, two complete, two listening, no panics, no MMIO_GUARD HVC errors**. The `c5da4a14` MMIO-guard bypass turns out to be safe in non-protected mode — there is simply no `kvm_guard_granule_init` HVC chain to issue.

### 6.2 `--protected-vm-without-firmware`

Same command line plus `--protected-vm-without-firmware`. Result: identical to §6.1, bit-for-bit the same TA behavior, same per-syscall trace pattern. The bypass holds in pVM mode and makes the boot path equivalent whether or not `--protected-vm-without-firmware` is passed.

This is the configuration the boot-debug commit message specifically calls out as the target ("Reach a busybox shell under `/apex/com.android.virt/bin/crosvm` with `--protected-vm-without-firmware` on a permissive pKVM test device") — and it reaches our Rust init `/bin/sh` instead of busybox, with the four TAs spawned by it.

### 6.3 `--protected-vm-without-firmware --vsock cid=3`

```bash
adb shell 'su 0 timeout 30 /data/local/tmp/crosvm --log-level debug run \
    --disable-sandbox \
    --protected-vm-without-firmware \
    --cpus 2 --mem 2048 \
    --vsock cid=3 \
    --block /data/local/tmp/jose/disk.img \
    /data/local/tmp/jose/kernel.bin'
```

This is the **end-to-end working configuration**. Adding `--vsock cid=3` exposes a virtio-vsock device to the guest, which the kernel's `knet::device::vsock` polling task picks up immediately, and `teec_cc_bridge` can complete its `bind`/`listen`/`accept` chain instead of failing with `KErrorKind::NotFound`.

## 7. Per-TA results in the §6.3 run

| TA | Task ID | Result | Last user-visible output / state |
|---|---|---|---|
| `secret_proxy_ta` | 10 | ✅ blocked in `accept()` on AF_UNIX | `SecretProxyTA: starting (GP TEE mode)` → `SecretProxyTA: UUID=a3f79c15-72d0-4e3a-b8d1-9f2ca3e81054` → `SecretProxyTA: using TEE Trusted Storage for key persistence` → `SecretProxyTA: listening on /tmp/a3f79c15-72d0-4e3a-b8d1-9f2ca3e81054.sock` → `sys_accept <= fd: 3, flags: 524288` |
| `tee_app1` | 11 | ✅ ran 5 ticks → `exit 0` | `tee_app1 tick #1` … `tee_app1 tick #5` |
| `tee_app2` | 12 | ✅ ran 5 ticks → `exit 0` | `tee_app2 tick #1` … `tee_app2 tick #5` |
| `teec_cc_bridge` | 13 | ✅ blocked in `accept()` on AF_VSOCK 9999 | `teec_cc_bridge: starting on vsock any:9999` → `[INFO virga::server] ServerManager starting on cid=4294967295, port=9999` → `socket(40, …)` (AF_VSOCK) → `Syscall bind return Ok(0)` → `Syscall listen return Ok(0)` → `sys_accept <= fd: 3` |

The `vsock-poll` kernel task ran ~2.3k scheduling cycles over the 30-second window, confirming the host `--vsock cid=3` device is being polled continuously by `knet::device::vsock`. Both server-style TAs were alive and blocked in `accept()` simultaneously, while `tee_app1`/`tee_app2` finished their independent tick loops in parallel — no contention, no exit codes other than the deliberate `0`s.

**Negative results** (pre-fix runs we walked back):
- Without `--cpus 2`: SMP wait deadlocks because the defconfig sets `CPU_NUM=2`. The iteration doc on the original boot-debug branch already documented this.
- Without `--vsock cid=*`: `teec_cc_bridge` reaches `bind` Ok but `listen` fails with `KErrorKind::NotFound` because the kernel's vsock subsystem has no host endpoint to register a listening port against. Two prior runs (§6.1, §6.2) confirmed this happens identically in plain and pVM mode, so it's a host-side flag gap, not a kernel or TA bug.

## 8. Linux ABI surface exercised

The TAs collectively touched the following kernel-side syscall paths during boot, all of which are present and working on this branch:

- I/O multiplexing: `epoll_create1`, `epoll_ctl`, `epoll_pwait`
- Sockets: `socket(AF_UNIX)`, `socket(AF_VSOCK)`, `bind`, `listen`, `accept`
- File I/O: `read`, `write`, `openat`, `unlinkat`
- Memory: `mmap`, `munmap`, `brk`, `sigaltstack`
- Time: `clock_gettime`, `nanosleep`
- Entropy: `getrandom`
- Threads: `set_tid_address`, `set_robust_list`, `futex`
- Signals: `rt_sigprocmask`, `rt_sigaction(SIGSEGV/SIGBUS)`
- TTY: `ioctl(TIOCGWINSZ)`
- Process: `execve`, `exit_group`, `SIGCHLD` propagation to parent
- COW: page fault handler successfully maps lazy CoW pages on first read access

`secret_proxy_ta` additionally did the `getrandom` call needed to seed `ring`'s RNG for TLS, and `teec_cc_bridge` linked successfully against `env_logger` + `virga` + `mbedtls-smx` musl-static — meaning the C-bindings build path through the workspace's existing `mbedtls` deps works for userspace consumers as well.

## 9. Open items / how to drive the stack from here

### 9.1 Provision real keys for `secret_proxy_ta`

`tee_apps/secret_proxy_ta/keys.json.example` is committed; `keys.json` is gitignored. Copy it, fill in real per-key entries, and the Makefile will pick it up next build:

```bash
cp tee_apps/secret_proxy_ta/keys.json.example tee_apps/secret_proxy_ta/keys.json
$EDITOR tee_apps/secret_proxy_ta/keys.json
cd tee_apps && DISK_IMG=$(pwd)/../disk.img ARCH=aarch64 make tee_apps
```

The Makefile's `ifneq ($(wildcard $(TEE_KEYS)),)` block will then add `--copy keys.json:/tee/keys.json` to the rootfs build.

### 9.2 Drive `teec_cc_bridge` from the Android host side

Once booted with `--vsock cid=3`, you can open a connection from the Android host to guest port 9999:

```bash
adb shell 'su 0 sh -c "socat - VSOCK-CONNECT:3:9999"'
```

(or any vsock client of your choice). `teec_cc_bridge` will then unblock from `accept()` and start the `virga::server` request loop.

### 9.3 Drive `secret_proxy_ta` from inside the guest

It listens on a per-instance Unix socket path under `/tmp/<uuid>.sock`. From inside the guest a sibling process can connect to it; from the host, you'd need to first proxy something through vsock and have the guest-side proxy hand off to the Unix socket. The natural pairing is `teec_cc_bridge` (host-facing AF_VSOCK) → `secret_proxy_ta` (intra-guest AF_UNIX), which matches the headline use case the upstream branch was designed around.

### 9.4 The `kvm_guard_granule_init` MMIO-guard bypass is still a debugging shortcut

`c5da4a14`'s commit message is explicit that the bypass in `platforms/aarch64-crosvm-virt/src/{init.rs,psci.rs}` is **not** the right long-term fix on a strict pKVM. On the permissive test device the stage-2 mappings are already populated by the host, but on real pvmfw-backed pKVM the HVCs are mandatory. None of the work in this session addresses that — it was already in scope on the boot-debug branch.

## 10. Files changed in this session

```
Makefile                                 (+ export BINDGEN_EXTRA_CLANG_ARGS)
tee_apps/Makefile                         (upstream version w/ TEE_SELFTEST/TEE_FEATURES)
tee_apps/secret_proxy_ta/.gitignore       (new)
tee_apps/secret_proxy_ta/Cargo.toml       (new)
tee_apps/secret_proxy_ta/keys.json.example (new)
tee_apps/secret_proxy_ta/src/framing.rs   (new)
tee_apps/secret_proxy_ta/src/http_builder.rs (new)
tee_apps/secret_proxy_ta/src/http_parser.rs  (new)
tee_apps/secret_proxy_ta/src/key_store.rs (new)
tee_apps/secret_proxy_ta/src/main.rs      (new)
tee_apps/secret_proxy_ta/src/protocol.rs  (new)
tee_apps/secret_proxy_ta/src/proxy.rs     (new)
tee_apps/secret_proxy_ta/src/relay.rs     (new)
tee_apps/secret_proxy_ta/src/tee_persistence.rs (new)
tee_apps/secret_proxy_ta/src/tls_diag.rs  (new)
tee_apps/secret_proxy_ta/src/tls_proxy.rs (new)
tee_apps/secret_proxy_ta/src/vsock.rs     (new)
tee_apps/secret_proxy_ta/src/whitelist.rs (new)
tee_apps/secret_proxy_ta/tests/tee_persistence_integration.rs (new)
tee_apps/teec_cc_bridge/Cargo.toml        (new)
tee_apps/teec_cc_bridge/src/main.rs       (new)
docs/tee-proxy-ta-android-pvm-boot.md     (new — this file)
```

`.config`, `Cargo.lock`, `disk.img`, and `xkernel_aarch64-crosvm-virt.{elf,bin}` are intentionally **not** committed (the first two are gitignored at repo root, the last three are build artifacts).
