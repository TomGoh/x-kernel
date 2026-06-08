# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
# See LICENSES for license details.
#
# Benchmark mode. `make BENCH=y ...` swaps the kernel `main()` for the in-kernel
# micro-benchmark harness (kbench) by enabling the `bench` app feature, exactly
# as scripts/make/unittest.mk does for `UNITTEST=y`.
ifeq ($(BENCH), y)
  APP_FEAT += bench
  # The benchmark kernel has no block/net/display devices (virtio is cropped),
  # so disable the QEMU-run virtio device defaults. This also satisfies the
  # virtio-bus sanity check in qemu.mk, which is why this file is included
  # before scripts/make/qemu.mk.
  BLK := n
  NET := n
  GRAPHIC := n
endif
