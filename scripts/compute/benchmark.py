"""Measure real VZ instances or a dedicated client organization, with no external service."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import secrets
import statistics
import tempfile
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from ios_replay.common import MIB
from ios_replay.compute import Command, File, Lease

LOAD = """
import hashlib, json, resource, time
data = bytes([77]) * (96 * 1024 * 1024)
start = time.perf_counter()
for i in range(12):
    result = hashlib.sha256(data).hexdigest()
used = resource.getrusage(resource.RUSAGE_SELF)
print(json.dumps(dict(digest=result, rss_kib=used.ru_maxrss,
    cpu_s=used.ru_utime+used.ru_stime, elapsed_s=time.perf_counter()-start)))
"""


def check(value, error):
    if not value:
        raise RuntimeError(error)


class Samples:
    def __init__(self):
        self.data = defaultdict(list)

    def push(self, name, value):
        self.data[name].append(value)

    @contextmanager
    def timer(self, name, *, size=None):
        begin = time.perf_counter()
        yield
        duration = time.perf_counter() - begin
        self.push(name + "_ms", duration * 1000)
        if size:
            self.push(name + "_mib_s", size / MIB / duration)

    def summary(self):
        def stats(values):
            values = sorted(values)
            return {
                "n": len(values),
                "min": round(values[0], 3),
                "p50": round(statistics.median(values), 3),
                "p95": round(values[math.ceil(0.95 * len(values)) - 1], 3),
                "max": round(values[-1], 3),
            }

        return {key: stats(values) for key, values in sorted(self.data.items())}


def measure(samples, action, put, get, save, restore, boot_id):
    for _ in range(3):
        with samples.timer("true"):
            result = action(["true"])
        check(result.code == 0, "Command failed")
    for mib in [1, 4]:
        payload = os.urandom(mib * MIB)
        name = f"/work/{mib}.bin"
        with samples.timer(f"upload_{mib}", size=len(payload)):
            put(name, payload)
        with samples.timer(f"download_{mib}", size=len(payload)):
            copy = get(name)
        check(payload == copy, "Byte mismatch")
    initial = boot_id()
    with samples.timer("snapshot"):
        snap = save()
    saved = boot_id()
    check(action(["rm", name]).code == 0, "Removal failed")
    with samples.timer("restore"):
        restore(snap)
    check(len({initial, saved, boot_id()}) == 3, "Expected two cold restarts")
    check(get(name) == payload, "Restore mismatch")


def remote(rounds):
    from ios_replay.sdk import VM, Client, Create

    samples = Samples()
    with Client() as client:
        check(not client.request("GET", "sessions")["sessions"], "Use a dedicated organization")
        boots = set()
        for _ in range(rounds):
            with samples.timer("reserve"):
                lease = client.create(Create(provider="vm", wait_seconds=0))
            vm = VM(client, lease["id"])
            try:
                info = vm.status()
                check(info["boot_id"] not in boots, "Reused machine")
                boots.add(info["boot_id"])
                samples.push("host_ready_ms", lease["ready_ms"])
                measure(
                    samples,
                    vm.run,
                    vm.upload,
                    lambda name, vm=vm: vm.download(name)[1],
                    vm.snapshot,
                    vm.restore,
                    lambda vm=vm: vm.status()["boot_id"],
                )
            finally:
                with samples.timer("destroy"):
                    check(client.destroy(vm.id)["state"] == "destroyed", "Release failed")
        check(not client.request("GET", "sessions")["sessions"], "Leases remaining")
    return {"path": "client", "image": lease["image"], "samples": samples.summary()}


def load_test(driver, machine, workers, rounds):
    import psutil

    def processes():
        return {
            proc
            for proc in psutil.process_iter(["name"])
            if proc.info["name"] == "com.apple.Virtualization.VirtualMachine"
        }

    def cpu(processes):
        values = [proc.cpu_times() for proc in processes]
        return sum(t.user + t.system for t in values)

    def rss(processes):
        return sum(proc.memory_info().rss for proc in processes) / MIB

    samples = Samples()
    original = processes()
    owners = [
        Lease(organization="bench-" + str(i), session=secrets.token_hex(16)) for i in range(workers)
    ]
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            with samples.timer("group_reserve"):
                list(pool.map(lambda owner: driver.create(owner, machine), owners))
            vms = [driver.instance(owner) for owner in owners]
            xpc = processes() - original
            check(len(xpc) == workers, "Ambiguous XPC set, repeat with no concurrent VZ starts")
            for vm in vms:
                check(vm.live, "Lost machine")
            processes_used = xpc | {psutil.Process(vm.process.pid) for vm in vms}
            samples.push("group_idle_rss_mib", rss(processes_used))
            for _ in range(rounds):
                barrier = threading.Barrier(workers + 1)

                def load(owner, barrier=barrier):
                    barrier.wait(timeout=10)
                    result = driver.execute(owner, Command(argv=["python3", "-ISc", LOAD]))
                    check(result.code == 0, "Workload failed")
                    return json.loads(result.stdout)

                tasks = [pool.submit(load, owner) for owner in owners]
                initial = cpu(processes_used)
                begin = time.perf_counter()
                barrier.wait(timeout=10)
                peak = 0
                while not all(task.done() for task in tasks):
                    peak = max(peak, rss(processes_used))
                    time.sleep(0.02)
                results = [task.result() for task in tasks]
                elapsed = time.perf_counter() - begin
                samples.push("group_cpu_cores", (cpu(processes_used) - initial) / elapsed)
                samples.push("group_elapsed_ms", elapsed * 1000)
                samples.push("group_peak_rss_mib", peak)
                check(len({result["digest"] for result in results}) == 1, "Digest mismatch")
                for result in results:
                    samples.push("guest_maxrss_mib", result["rss_kib"] / 1024)
                    samples.push("guest_sha_ms", result["elapsed_s"] * 1000)
                    samples.push("guest_cpu_ms", result["cpu_s"] * 1000)
    finally:
        for owner in owners:
            driver.destroy(owner)
    gone, live = psutil.wait_procs(list(xpc), timeout=5)
    check(not live and len(gone) == workers, "Virtualization process still running")
    return samples.summary()


def local(image_path, expected, rounds, base):
    import psutil

    from ios_replay.vm.driver import VZ, profile
    from ios_replay.vm.image import FILES, Image
    from ios_replay.vm.ownership import Ownership
    from ios_replay.vm.qualify import qualify

    check(psutil.virtual_memory().available > 6 * 1024 * MIB, "Need 6 GiB free memory")
    check(psutil.disk_usage(base).free > 10 * 1024 * MIB, "Need 10 GiB disk headroom")
    samples = Samples()
    with samples.timer("verify"):
        image = Image.verify(image_path, expected)
    home = Path(tempfile.mkdtemp(dir=base, prefix="benchmark-"))
    state = Ownership(home)
    driver = VZ(state, image)
    machine = profile(image)
    boots = set()
    try:
        probe = qualify(driver, machine)
        for _ in range(rounds):
            owner = Lease(organization="bench", session=secrets.token_hex(16))
            with samples.timer("reserve"):
                driver.create(owner, machine)
            try:
                vm = driver.instance(owner)
                check(vm.boot["boot_id"] not in boots, "Reused machine")
                boots.add(vm.boot["boot_id"])
                samples.push("disk_initial_mib", vm.disk.stat().st_blocks / 2048)

                def put(name, data, owner=owner):
                    meta = File(path=name, size=len(data), sha256=hashlib.sha256(data).hexdigest())
                    driver.upload(owner, meta, io.BytesIO(data))

                def get(name, owner=owner):
                    stream = io.BytesIO()
                    driver.download(owner, name, stream)
                    return stream.getvalue()

                measure(
                    samples,
                    lambda argv, owner=owner: driver.execute(owner, Command(argv=argv)),
                    put,
                    get,
                    lambda owner=owner: driver.snapshot(owner),
                    lambda snap, owner=owner: driver.restore(owner, snap),
                    lambda vm=vm: vm.boot["boot_id"],
                )
                samples.push("disk_written_mib", vm.disk.stat().st_blocks / 2048)
                samples.push("checkpoint_mib", (vm.folder / "checkpoint").stat().st_blocks / 2048)
            finally:
                with samples.timer("destroy"):
                    driver.destroy(owner)
        loads = {str(n): load_test(driver, machine, n, min(rounds, 5)) for n in (1, 2)}
    finally:
        state.close()
    # Leave anything unknown untouched for manual inspection.
    state.active.rmdir()
    state.lost.rmdir()
    (home / "node.lock").unlink()
    (home / "identity.key").unlink()
    home.rmdir()
    return {
        "path": "driver",
        "qualification": probe,
        "image_mib": round(sum((image.folder / name).stat().st_size for name in FILES) / MIB, 2),
        "samples": samples.summary(),
        "concurrency": loads,
    }


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--image", type=Path)
    mode.add_argument("--client", action="store_true", help="use a dedicated empty organization")
    parser.add_argument("--sha256")
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.rounds <= 50 or bool(args.image) != bool(args.sha256):
        parser.error("Use 1–50 rounds and an approved SHA-256 with --image")
    if args.output.exists():
        parser.error("Choose a new results file")
    args.output.parent.mkdir(exist_ok=True, parents=True, mode=0o700)
    result = (
        remote(args.rounds)
        if args.client
        else local(args.image, args.sha256, args.rounds, args.output.parent)
    )
    with args.output.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print(args.output)
