# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Performance benchmark for block device emulation under application-like workloads."""

import json
import os
from pathlib import Path

import pytest

import host_tools.drive as drive_tools
from framework.artifacts import ACPI_GUEST_KERNELS, pin_guest_kernel

pytestmark = pin_guest_kernel(ACPI_GUEST_KERNELS)

GUEST_SCRIPT = Path(__file__).parents[2] / "host_tools" / "block_workloads.py"
SCRATCH_SIZE_MB = 2048
GUEST_MEM_MIB = 1024

# workload -> (metric, unit). `read_tree` and `py_import` read the root filesystem from a cold
# guest page cache; `copy_tree` and `sqlite` write to an ext4 scratch drive.
WORKLOADS = {
    "read_tree": ("read_tree_time", "Milliseconds"),
    "py_import": ("py_import_time", "Milliseconds"),
    "copy_tree": ("copy_tree_time", "Milliseconds"),
    "sqlite": ("sqlite_commits", "Count/Second"),
}


@pytest.mark.nonci
@pytest.mark.parametrize("vcpu_count", [1, 2], ids=["1vcpu", "2vcpu"], indirect=True)
@pytest.mark.parametrize("workload", list(WORKLOADS))
def test_block_workload_performance(uvm, vcpu_count, io_engine, workload, metrics):
    """
    Run a workload that an application could plausibly issue against the block devices.
    """
    vm = uvm
    vm.spawn(log_level="Info", emit_metrics=True)
    vm.basic_config(vcpu_count=vcpu_count, mem_size_mib=GUEST_MEM_MIB)
    vm.add_net_iface()
    fs = drive_tools.FilesystemFile(
        os.path.join(vm.fsfiles, "scratch"), SCRATCH_SIZE_MB
    )
    vm.add_drive("scratch", fs.path, io_engine=io_engine)
    vm.start()

    metric, unit = WORKLOADS[workload]
    metrics.set_dimensions(
        {
            "performance_test": "test_block_workload_performance",
            "io_engine": io_engine,
            "workload": workload,
            **vm.dimensions,
        }
    )
    vm.pin_threads(0)

    vm.ssh.scp_put(GUEST_SCRIPT, "/tmp/block_workloads.py")
    vm.ssh.check_output("mkdir -p /tmp/scratch && mount /dev/vdb /tmp/scratch")
    _, stdout, _ = vm.ssh.check_output(
        f"python3 /tmp/block_workloads.py {workload}", timeout=240
    )
    for sample in json.loads(stdout):
        metrics.put_metric(metric, sample, unit)
