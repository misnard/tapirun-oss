"""Privileged guest PID 1, packaged in the initrd. Never run on the host."""

import contextlib
import ctypes
import hashlib
import json
import os
import pwd
import resource
import selectors
import signal
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path

WORKER = 1000
GROUP = Path("/sys/fs/cgroup/job")
CHUNK = 64 * 1024
LIMIT = 16 * 1024 * 1024


def system(*args):
    subprocess.run(args, check=True, stdin=subprocess.DEVNULL)


def initialize():
    if os.getpid() != 1 or os.uname().machine not in ("aarch64", "x86_64"):
        raise RuntimeError("Only run inside the Tapirun initramfs")
    os.environ.clear()
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.umask(0o077)
    system("mount", "-o", "remount,hidepid=2,nosuid,noexec,nodev", "/proc")
    system("mount", "-t", "tmpfs", "-o", "mode=1777,nosuid,nodev,size=96m", "tmpfs", "/tmp")
    system("mount", "-t", "cgroup2", "none", "/sys/fs/cgroup")
    (GROUP.parent / "cgroup.subtree_control").write_text("+memory +pids")
    GROUP.mkdir()
    (GROUP / "pids.max").write_text("128")
    memory = int(Path("/proc/meminfo").read_text().split()[1]) * 1024
    (GROUP / "memory.max").write_text(str(memory * 3 // 4))
    (GROUP / "memory.oom.group").write_text("1")
    if "stackbrd=new" in Path("/proc/cmdline").read_text().split():
        system("mkfs.ext4", "-Fq", "-m", "0", "/dev/vdb")
    system("mount", "-t", "ext4", "-o", "nosuid,nodev", "/dev/vdb", "/work")
    os.chown("/work", 1000, 1000)
    os.chmod("/work", 0o700)


def report():
    return {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "protocol": 1,
        "worker": pwd.getpwnam("worker").pw_uid,
        "pids": int((GROUP / "pids.max").read_text()),
        "cgroup_kill": (GROUP / "cgroup.kill").is_file(),
        "arch": os.uname().machine,
        "kernel": os.uname().release,
        "cpus": os.cpu_count(),
        "memory_kib": int(Path("/proc/meminfo").read_text().split()[1]),
        "disk_bytes": int(Path("/sys/class/block/vdb/size").read_text()) * 512,
        "links": sorted(os.listdir("/sys/class/net")),
        "mounts": [row.split()[:4] for row in Path("/proc/mounts").read_text().splitlines()],
    }


@contextlib.contextmanager
def directory(path, create=False):
    """Walk below /work one component at a time without ever following a link."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/work", flags)
    try:
        if path != "/work":
            if not path.startswith("/work/"):
                raise ValueError
            for part in path.split("/")[2:]:
                if part in {"", ".", ".."}:
                    raise ValueError
                if create:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(part, 0o700, dir_fd=fd)
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def files_as_worker(path, create=False):
    parent, name = path.rsplit("/", 1)
    if name in {"", ".", ".."}:
        raise ValueError
    os.setgroups([])
    os.setegid(WORKER)
    os.seteuid(WORKER)
    try:
        with directory(parent, create) as folder:
            yield folder, name
    finally:
        os.seteuid(0)
        os.setegid(0)


def send(channel, **header):
    channel.sendall(json.dumps(header, separators=(",", ":")).encode() + b"\n")


def regular(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != WORKER:
        raise ValueError


def upload(channel, reader, path, size, sha256):
    if not 0 <= size <= LIMIT:
        raise ValueError
    with files_as_worker(path, True) as (folder, name):
        with contextlib.suppress(FileNotFoundError):
            regular(os.stat(name, dir_fd=folder, follow_symlinks=False))
        tmp = ".upload-" + os.urandom(16).hex()
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=folder)
        try:
            digest = hashlib.sha256()
            with os.fdopen(fd, "wb") as target:
                send(channel, type="accept")
                remaining = size
                write_error = False
                while remaining:
                    data = reader.read(min(remaining, CHUNK))
                    if not data:
                        raise EOFError
                    digest.update(data)
                    remaining -= len(data)
                    # Drain the frame even when /work is full.
                    if not write_error:
                        try:
                            target.write(data)
                        except OSError:
                            write_error = True
                if write_error:
                    raise OSError
                target.flush()
                os.fsync(fd)
            if digest.hexdigest() != sha256:
                send(channel, type="error", code="checksum_mismatch")
                return
            os.replace(tmp, name, src_dir_fd=folder, dst_dir_fd=folder)
            send(channel, type="ok", sha256=sha256, size=size)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=folder)


def download(channel, path):
    with files_as_worker(path) as (folder, name):
        info = os.stat(name, dir_fd=folder, follow_symlinks=False)
        regular(info)
        if info.st_size > LIMIT:
            send(channel, type="error", code="file_too_large")
            return
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=folder)
        with os.fdopen(fd, "rb") as source:
            regular(os.fstat(fd))
            send(channel, type="file", size=info.st_size)
            digest = hashlib.sha256()
            while data := source.read(CHUNK):
                channel.sendall(data)
                digest.update(data)
            send(channel, type="ok", sha256=digest.hexdigest(), size=info.st_size)


def drop_privileges():
    # The supervisor is single-threaded. Place the child into a kernel-enforced
    # group before it can create descendants, even those which change sessions.
    (GROUP / "cgroup.procs").write_text("0")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    if ctypes.CDLL(None).prctl(38, 1, 0, 0, 0):  # PR_SET_NO_NEW_PRIVS
        raise OSError
    os.setgroups([])
    os.setgid(WORKER)
    os.setuid(WORKER)


def reap():
    (GROUP / "cgroup.kill").write_text("1")
    until = time.monotonic() + 2
    while time.monotonic() < until:
        try:
            if os.waitpid(-1, os.WNOHANG)[0] == 0:
                time.sleep(0.005)
        except ChildProcessError:
            if "populated 0" in (GROUP / "cgroup.events").read_text():
                return
    raise RuntimeError("Cannot confirm descendant termination")


def execute(channel, reader, argv, cwd, env, stdin_size, timeout_seconds, output_limit):
    if not 0 <= stdin_size <= 1024**2 or not 1 <= output_limit <= LIMIT:
        raise ValueError
    with tempfile.TemporaryFile(dir="/run") as stdin:
        data = reader.read(stdin_size)
        if len(data) != stdin_size:
            raise EOFError
        stdin.write(data)
        stdin.seek(0)
        values = {"HOME": "/work", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "USER": "worker"}
        with directory(cwd) as fd, open(f"/proc/self/fd/{stdin.fileno()}", "rb") as readonly:
            try:
                proc = subprocess.Popen(
                    argv,
                    cwd=f"/proc/self/fd/{fd}",
                    env=values | env,
                    stdin=readonly,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    preexec_fn=drop_privileges,
                    start_new_session=True,
                )
            except (OSError, subprocess.SubprocessError) as err:
                reap()
                send(channel, type="error", code="exec_failed", errno=getattr(err, "errno", None))
                return
        try:
            send(channel, type="started")
            with selectors.DefaultSelector() as streams:
                streams.register(proc.stdout, selectors.EVENT_READ, "stdout")
                streams.register(proc.stderr, selectors.EVENT_READ, "stderr")
                streams.register(channel, selectors.EVENT_READ, "control")
                deadline = time.monotonic() + timeout_seconds
                remaining = output_limit
                timed_out = cancelled = truncated = False
                killed = False
                while True:
                    if not killed:
                        timed_out = time.monotonic() >= deadline
                        if cancelled or timed_out or proc.poll() is not None:
                            (GROUP / "cgroup.kill").write_text("1")
                            killed = True
                    if killed and len(streams.get_map()) == 1:
                        break
                    for key, _ in streams.select(0.03):
                        if key.data == "control":
                            if channel.recv(1) != b"\x03":
                                raise EOFError
                            cancelled = True
                            continue
                        chunk = os.read(key.fd, CHUNK)
                        if not chunk:
                            streams.unregister(key.fileobj)
                            continue
                        n = min(len(chunk), remaining)
                        if n:
                            send(channel, type=key.data, size=n)
                            channel.sendall(chunk[:n])
                        truncated |= n < len(chunk)
                        remaining -= n
        finally:
            (GROUP / "cgroup.kill").write_text("1")
            proc.wait(timeout=2)
            proc.stdout.close()
            proc.stderr.close()
            reap()
    send(
        channel,
        type="exit",
        code=proc.returncode,
        timed_out=timed_out,
        cancelled=cancelled,
        truncated=truncated,
    )


class Serial:
    """One private virtio port backed by QEMU's pipes, not a Linux console."""

    def __init__(self):
        for _ in range(250):
            for name in Path("/sys/class/virtio-ports").glob("vport*/name"):
                if name.read_text().strip() == "stackbrd.guest":
                    path = Path("/dev") / name.parent.name
                    if path.exists():
                        os.chmod(path, 0o600)
                        self.fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
                        return
            time.sleep(0.02)
        raise RuntimeError("Missing private virtio port")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        os.close(self.fd)

    def fileno(self):
        return self.fd

    def makefile(self, mode):
        return os.fdopen(os.dup(self.fd), mode)

    def recv(self, size):
        return os.read(self.fd, size)

    def sendall(self, data):
        view = memoryview(data)
        while view:
            written = os.write(self.fd, view)
            if not written:
                raise BrokenPipeError
            view = view[written:]


def connect():
    if "stackbrd-channel=virtio" in Path("/proc/cmdline").read_text().split():
        return Serial()
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as listener:
        listener.bind((socket.VMADDR_CID_ANY, 4050))
        listener.listen(1)
        channel, peer = listener.accept()
        if peer[0] != socket.VMADDR_CID_HOST:
            channel.close()
            raise RuntimeError("Only the hypervisor can initiate a connection")
        return channel


def main():
    initialize()
    channel = connect()
    with channel, channel.makefile("rb") as reader:
        # The host owns the only connection. Never listen again during this boot.
        send(channel, type="hello", **report())
        while line := reader.readline(4 * 1024**2):
            # An interrupt arriving just as the child exits belongs to the old command.
            if not line.endswith(b"\n"):
                raise EOFError
            request = json.loads(line.lstrip(b"\x03"))
            op = request.pop("op")
            try:
                if op == "exec":
                    execute(channel, reader, **request)
                elif op == "put":
                    upload(channel, reader, **request)
                elif op == "get":
                    download(channel, **request)
                elif op == "stop":
                    system("umount", "/work")
                    send(channel, type="stopped")
                    # The launcher stops the guest on acknowledgement. Linux PID 1
                    # must not exit first while the host is copying the disk.
                    while True:
                        signal.pause()
                else:
                    raise ValueError
            except (OSError, ValueError):
                send(channel, type="error", code="guest_access_denied")
    # PID 1 must not exit on EOF. The host monitor owns shutdown of this boot.
    while True:
        signal.pause()


if __name__ == "__main__":
    main()
