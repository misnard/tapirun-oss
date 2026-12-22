"""Run on the isolated Linux client. Drop and reopen its dedicated tunnel after READY."""

import base64
import os
import time

from ios_replay.sdk import VM, Client, Command, Create, ReplayError


def main():
    with Client(timeout=6) as client:
        vm = VM(client, client.create(Create(provider="vm"))["id"])
        try:
            job = vm.start(
                Command(argv=["sh", "-c", "echo once >> count; echo ready; sleep 15; cat count"])
            )
            first = vm.read(job["id"], wait=2)
            if base64.b64decode(first["stdout_b64"]) != b"ready\n":
                raise RuntimeError("Missing initial output")
            print("READY", flush=True)
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                try:
                    vm.read(job["id"], out=first["stdout_next"], wait=2)
                except ReplayError as exc:
                    if exc.code not in (
                        "connection_interrupted",
                        "connection_failed",
                        "network_timeout",
                    ):
                        raise
                    start = time.monotonic()
                    print("DISCONNECTED", exc.code, flush=True)
                    break
            else:
                raise RuntimeError("The SSH tunnel was not interrupted")
            deadline = time.monotonic() + 45
            while True:
                try:
                    info = vm.status()
                    break
                except ReplayError as exc:
                    if (
                        exc.code
                        not in ("connection_interrupted", "connection_failed", "network_timeout")
                        or time.monotonic() >= deadline
                    ):
                        raise
                    time.sleep(0.25)
            if info["command"]["id"] != job["id"]:
                raise RuntimeError("Unexpected command on reconnect")
            print(
                "RESUMED",
                round(time.monotonic() - start, 3),
                "seconds",
                info["command"]["status"],
                flush=True,
            )
            result = vm.wait(job["id"])
            if (
                result.code
                or result.stdout != b"ready\nonce\n"
                or vm.download("/work/count")[1] != b"once\n"
            ):
                raise RuntimeError("Unexpected or repeated effect")
            print("Verified single execution and file after reconnection.")
        finally:
            client.destroy(vm.id)


if __name__ == "__main__":
    os.umask(0o077)
    main()
