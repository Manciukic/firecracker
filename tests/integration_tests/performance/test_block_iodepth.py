# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Performance benchmark for block device emulation across guest queue depths."""

import os

import pytest

import framework.utils_fio as fio
import host_tools.drive as drive_tools
from framework.artifacts import GUEST_KERNEL_DEFAULT, pin_guest_kernel
from integration_tests.performance.test_block import (
    BLOCK_DEVICE_SIZE_MB,
    GUEST_MEM_MIB,
    emit_fio_metrics,
    run_fio,
)

# One guest kernel keeps the matrix small enough for a single job.
pytestmark = pin_guest_kernel(GUEST_KERNEL_DEFAULT)


@pytest.mark.nonci
@pytest.mark.parametrize("vcpu_count", [1, 2], ids=["1vcpu", "2vcpu"], indirect=True)
@pytest.mark.parametrize("fio_mode", [fio.Mode.RANDREAD, fio.Mode.RANDWRITE])
@pytest.mark.parametrize("iodepth", [1, 2, 4, 8, 16, 32], ids=lambda d: f"qd{d}")
@pytest.mark.parametrize("threaded", [False, True], ids=["inline", "threaded"])
def test_block_iodepth_performance(
    uvm, vcpu_count, io_engine, fio_mode, iodepth, threaded, metrics, results_dir
):
    """
    Run libaio fio at a given queue depth per job, with one job per vCPU.
    """
    num_queues = vcpu_count if threaded else None
    vm = uvm
    vm.spawn(log_level="Info", emit_metrics=True)
    vm.basic_config(vcpu_count=vcpu_count, mem_size_mib=GUEST_MEM_MIB)
    vm.add_net_iface()
    fs = drive_tools.FilesystemFile(
        os.path.join(vm.fsfiles, "scratch"), BLOCK_DEVICE_SIZE_MB
    )
    vm.add_drive("scratch", fs.path, io_engine=io_engine, num_queues=num_queues)
    vm.start()

    metrics.set_dimensions(
        {
            "performance_test": "test_block_iodepth_performance",
            "io_engine": io_engine,
            "num_queues": str(num_queues) if threaded else "inline",
            "fio_mode": fio_mode,
            "fio_iodepth": str(iodepth),
            **vm.dimensions,
        }
    )

    next_cpu = vm.pin_threads(0)
    if threaded:
        assert vm.pin_block_workers("scratch", next_cpu) == next_cpu + num_queues

    run_fio(vm, fio_mode, 4096, results_dir, fio.Engine.LIBAIO, iodepth=iodepth)
    emit_fio_metrics(results_dir, metrics)
