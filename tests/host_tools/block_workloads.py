#!/usr/bin/env python3
# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Application-like block workloads, run inside the guest.

Usage: block_workloads.py WORKLOAD. Prints a JSON list of samples, one per repetition.
Only the Python standard library is used, so that it runs on every CI rootfs.
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time

SCRATCH = "/tmp/scratch"
TREE = "/usr"


def drop_caches():
    """Write back dirty pages and drop the guest page cache"""
    os.sync()
    with open("/proc/sys/vm/drop_caches", "w", encoding="ascii") as f:
        f.write("3")


def timed_ms(func):
    """Milliseconds `func` took"""
    start = time.monotonic()
    func()
    return (time.monotonic() - start) * 1000


def read_tree():
    """Read every regular file under TREE"""
    buf = bytearray(1 << 20)
    for root, _, files in os.walk(TREE):
        for name in files:
            path = os.path.join(root, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb", buffering=0) as f:
                while f.readinto(buf):
                    pass


def py_import():
    """Start an interpreter that imports a large library from the root filesystem"""
    subprocess.run(
        [sys.executable, "-c", "import boto3; boto3.session.Session()"], check=True
    )


def copy_tree():
    """Copy TREE onto the scratch drive and write it back"""
    shutil.copytree(TREE, os.path.join(SCRATCH, "tree"), symlinks=True)
    os.sync()


def cold_read(func, reps):
    """Time `func` from a cold guest page cache, `reps` times"""
    samples = []
    for _ in range(reps):
        drop_caches()
        samples.append(timed_ms(func))
    return samples


def workload_copy_tree(reps=5):
    """Time copying many small files to the scratch drive"""
    read_tree()  # the source stays in the guest page cache: only the writes are timed
    samples = []
    for _ in range(reps):
        samples.append(timed_ms(copy_tree))
        shutil.rmtree(os.path.join(SCRATCH, "tree"))
        os.sync()
    return samples


def workload_sqlite(windows=5, window_sec=3):
    """Commits per second of single-row transactions, one sample per window"""
    db = sqlite3.connect(os.path.join(SCRATCH, "test.db"))
    db.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, payload BLOB)")
    db.commit()
    payload = os.urandom(1024)
    samples = []
    for _ in range(windows):
        commits = 0
        start = time.monotonic()
        while time.monotonic() - start < window_sec:
            db.execute("INSERT INTO t (payload) VALUES (?)", (payload,))
            db.commit()
            commits += 1
        samples.append(commits / (time.monotonic() - start))
    db.close()
    return samples


WORKLOADS = {
    "read_tree": lambda: cold_read(read_tree, 5),
    "py_import": lambda: cold_read(py_import, 10),
    "copy_tree": workload_copy_tree,
    "sqlite": workload_sqlite,
}

if __name__ == "__main__":
    print(json.dumps(WORKLOADS[sys.argv[1]]()))
