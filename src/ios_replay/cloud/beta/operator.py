"""Local operator state machine. Only the serving process writes a live volume."""

from __future__ import annotations

import os
import re
import sqlite3
import subprocess
import time
from dataclasses import asdict
from pathlib import Path

import httpx
from pydantic import TypeAdapter

from ...common import ReplayError
from ..cli import private_json, read_secret, save, write_json
from ..identity import issue, organization
from ..ingress import Listeners
from ..protocol import Name, digest, uid
from ..recovery import stage
from ..store import Store, exclusive, private
from . import status, volumes
from .probe import CHECKS, validate_proof
from .release import REVISION, Release, reopen, require

STATE = "rollout.json"
INSTANCE = "instance.json"


def init(root, args):
    pin = args.key_sha256
    require(pin and re.fullmatch("[a-f0-9]{64}", pin), "missing_pin")
    ports = Listeners(args.port, args.worker_port, args.client_port)
    cfg = {"pin": pin, "ports": asdict(ports), "target": f"127.0.0.1:{ports.owner}", "format": 1}
    adopting = args.verb == "adopt"
    if root.exists():
        target = Target(root)
        require(cfg.items() <= target.config.items(), "different_target")
        if adopting:
            require(target.config.get("adopted") == args.revision, "different_target")
        return target.view()
    if adopting:
        require(
            args.from_volume
            and args.release
            and args.revision
            and REVISION.fullmatch(args.revision),
            "expected_legacy_release",
        )
        source = args.from_volume.expanduser().absolute()
        require(source.resolve() not in root.resolve().parents, "invalid_volume")
        cfg["adopted"] = Release(args.release, pin, args.revision, legacy=True).revision
    with ports.bind(), stage(root) as tmp:
        folder = tmp / "control"
        initial = {}
        if adopting:
            org, scope, comparison = volumes.import_stopped(source, folder, args.owner_key)
            initial.update(
                comparison=comparison,
                backup=volumes.checkpoint(folder, tmp / "backups" / "adoption"),
            )
        else:
            db = Store(folder)
            try:
                with db.write():
                    org, secret = organization(
                        db,
                        TypeAdapter(Name).validate_python(args.organization),
                        TypeAdapter(Name).validate_python(args.owner),
                    )
                    save(folder / "owner.key", secret)
                scope = db.one("SELECT scope FROM controller")[0]
            finally:
                db.db.close()
        cfg.update(inode=tmp.stat().st_ino, org=org, scope=scope)
        write_json(tmp / INSTANCE, cfg)
        write_json(folder / "managed.json", {"scope": cfg["scope"]})
        write_json(
            tmp / STATE,
            {
                **initial,
                "status": "ready",
                "mode": "stopped",
                "step": "idle",
                "generation": uid(),
                "active": None,
            },
        )
        for d in ("runtimes", "receipts", "backups", "logs", "scratch"):
            private(tmp / d)
    return Target(root).view()


class Target:
    def __init__(self, root):
        self.root = root
        self.folder = root / "control"
        if (root / "retired.json").exists():
            raise ReplayError(
                "source_retired", "This source was handed over. Use the recipient.", 409
            )
        if not (root / INSTANCE).is_file() or root.is_symlink():
            raise ReplayError("unmanaged_volume", "Use beta init in a new private directory.", 409)
        self.config = cfg = private_json(private(root) / INSTANCE)
        self.ports = Listeners(**cfg["ports"])
        self.pin = cfg["pin"]
        require(cfg["inode"] == root.stat().st_ino, "different_target")
        if cfg["format"] != 1:
            from .handover import check_binding

            check_binding(root, cfg)
        with volumes.reader(self.folder) as db:
            require(
                db.execute("SELECT scope FROM controller").fetchone()[0] == cfg["scope"],
                "different_target",
            )
        self.state = private_json(root / STATE)

    def update(self, **changes):
        value = self.state | changes
        write_json(self.root / STATE, value)
        self.state = value

    def view(self):
        return status.local(self.root, self.config, self.state, running=self.live())

    def live(self):
        try:
            with exclusive(self.folder):
                return False
        except ReplayError as exc:
            if exc.code == "already_running":
                return True
            raise

    def start_attempt(self, action, revision, **options):
        require(self.state["step"] == "idle", "pending_rollout")
        values = {
            "action": action,
            "attempt": uid(),
            "requested": revision,
            "started": time.time(),
            "reason": None,
            "status": "preparing",
            "step": "preparing",
            "source": self.state.get("active"),
            "proposal": None,
            "checks": {},
            "comparison": None,
            "stopped_at": None,
            "ready_at": None,
            "downtime": 0.0,
            "downtime_partial": False,
            "checked_at": None,
        }
        self.update(**(values | options))

    def complete(self, result, mode, reason=None, **extra):
        state = self.state
        # The receipt is written first. A crash before publishing the decision
        # resumes the same attempt, including its original notification ID.
        path = self.root / "receipts" / (state["attempt"] + ".json")
        if path.exists():
            receipt = private_json(path)
            require(
                receipt["attempt"] == state["attempt"] and receipt["result"] == result,
                "receipt_conflict",
            )
        else:
            now = time.time()
            stopped = state["stopped_at"]
            ready = state["ready_at"]
            observed = self.view()["observed"] if self.live() else None
            receipt = {
                "attempt": state["attempt"],
                "target": self.config["target"],
                "requested": state["requested"],
                "observed": observed,
                "started": state["started"],
                "finished": now,
                "result": result,
                "reason": reason,
                "seconds": round(now - state["started"], 3),
                "downtime_seconds": round(
                    state.get("downtime", 0) + (max(0, (ready or now) - stopped) if stopped else 0),
                    3,
                ),
                "downtime_partial": state.get("downtime_partial", False),
                "checks": state["checks"],
                "backup": state.get("backup"),
                "comparison": state.get("comparison"),
            }
            write_json(path, receipt)
        self.update(
            step="idle",
            status=result,
            mode=mode,
            reason=reason,
            checked_at=receipt["finished"],
            receipt=receipt,
            **extra,
        )
        if state.get("probe") and (self.root / "probe.key").exists():
            (self.root / "probe.key").unlink()

    def deploy(self, path, revision):
        require(path is not None and revision and REVISION.fullmatch(revision), "expected_revision")
        if self.state["step"] != "idle":
            require(
                self.state["requested"] == revision and self.state["action"] == "deploy",
                "pending_rollout",
            )
            return self.resume()
        if (
            self.state["status"] == "verified"
            and self.state["requested"] == revision
            and self.proved(revision)
        ):
            try:
                candidate = Release(path, self.pin, revision)
                require(self.state["active"] == candidate.description, "release_mismatch")
            except ReplayError as exc:
                self.start_attempt("deploy", revision)
                self.complete("failed", self.state["mode"], exc.code)
                raise
            if self.live():
                self.check_service()
                return
            return self.restart()
        self.start_attempt("deploy", revision, input=str(path.expanduser().absolute()))
        self.resume()

    def prepare(self):
        if not self.live():
            with self.ports.bind():
                pass
        candidate = Release(Path(self.state["input"]), self.pin, self.state["requested"])
        if self.config.get("recipient"):
            require(candidate.version.startswith("0.8."), "unsupported_release")
            if not self.state.get("active"):
                require(
                    candidate.revision == self.config["revision"], "unexpected_recipient_release"
                )
        candidate.install(self.root)
        self.update(
            step="drain",
            status="draining",
            mode="drain",
            proposal=candidate.description,
            checks={"signature": True, "kits": True, "runtime": True, "console": True},
        )

    def reopen_verified(self):
        """Recover the last verified process without advancing an operator transition."""
        active = self.state.get("active")
        require(
            active and active == self.state.get("good") and self.proved(active["revision"]),
            "no_verified_release",
        )
        with exclusive(self.folder), volumes.reader(self.folder) as db:
            require(
                db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
                and not db.execute("PRAGMA foreign_key_check").fetchone(),
                "invalid_volume",
            )
        # A previous process may have left its last readiness sample on disk.
        self.update(generation=uid())
        return self.launch()

    def observe_outage(self):
        # A cold operator cannot date a crash from the last heartbeat. Count
        # only the observed part and distinguish it from a planned stop.
        if self.state.get("active") and not self.state.get("stopped_at"):
            self.update(stopped_at=time.time(), downtime_partial=True)

    def service_restored(self):
        stopped = self.state.get("stopped_at")
        ready = self.state.get("ready_at")
        if stopped or ready:
            elapsed = max(0, (ready or time.time()) - stopped) if stopped else 0
            self.update(
                downtime=self.state.get("downtime", 0) + elapsed,
                stopped_at=None,
                ready_at=None,
            )

    def drain(self):
        if not self.live():
            self.observe_outage()
            with volumes.reader(self.folder) as db:
                pending = any(volumes.blockers(db).values())
            if pending:
                # The operator explicitly resumed an interrupted drain. Restore
                # the original service only for existing leases and uploads.
                # A dead process cannot clear a pending worker receipt by itself.
                self.update(mode="drain", status="draining")
                self.reopen_verified()
                self.service_restored()
                raise ReplayError(
                    "busy", "Finish existing work on the recovered server, then resume.", 409
                )
        else:
            if self.state.get("mode") == "drain" and self.state.get("downtime_partial"):
                self.service_restored()
            self.update(mode="drain", status="draining", reason=None)
            # Check both the journal and the last process sample. The process
            # checks a second time before closing its actual sockets.
            with volumes.reader(self.folder) as db:
                volumes.idle(db)
            if any(self.view()["blockers"].values()):
                raise ReplayError("busy", "A lease or transfer still blocks the cutover.", 409)
            self.update(mode="stop", stopped_at=self.state.get("stopped_at") or time.time())
            deadline = time.monotonic() + 35
            while self.live():
                if time.monotonic() >= deadline:
                    self.update(mode="drain", stopped_at=None)
                    raise ReplayError("busy", "Finish outstanding work and resume.", 409)
                time.sleep(0.15)
        with exclusive(self.folder), volumes.reader(self.folder) as db:
            volumes.idle(db)
            # A process killed between the operator's decision and its next
            # heartbeat may not have had time to retire the temporary key.
            if (probe := self.state.get("probe")) and db.execute(
                "SELECT 1 FROM credentials WHERE id=? AND hash=? AND revoked IS NULL",
                (probe["id"], probe["hash"]),
            ).fetchone():
                store = Store(self.folder)
                try:
                    store.run(
                        "UPDATE credentials SET revoked=? WHERE id=? AND hash=? AND revoked IS NULL",
                        time.time(),
                        probe["id"],
                        probe["hash"],
                    )
                finally:
                    store.db.close()
        self.update(step="stopped", mode="stopped", status="maintenance", reason=None)

    def snapshot(self):
        state = self.state
        if state.get("active"):
            name = state["attempt"] + ("-recovery" if state["action"] == "recover" else "")
            snapshot = volumes.checkpoint(self.folder, self.root / "backups" / name)
            self.update(backup=snapshot)
        if state["action"] == "stop":
            self.update(step="idle", mode="stopped", status="stopped")
            return
        candidate = reopen(state["proposal"], self.pin)
        runtime = candidate.install(self.root)
        before = volumes.prove_compatible(self.folder, self.root / "scratch", runtime)
        self.update(comparison=before, step="checked")

    def make_probe(self):
        """One short-lived service key per attempt. Rollback never revives one."""
        cfg = self.config
        path = self.root / "probe.key"
        name = "Probe " + self.state["attempt"]
        with exclusive(self.folder):
            db = Store(self.folder)
            try:
                with db.write():
                    existing = db.one(
                        "SELECT * FROM credentials WHERE org=? AND name=? AND kind='service' AND revoked IS NULL",
                        cfg["org"],
                        name,
                    )
                    if existing:
                        require(
                            digest(read_secret(path, None)) == existing["hash"], "probe_pending"
                        )
                        return {"hash": existing["hash"], "id": existing["id"]}
                    owner = db.one(
                        "SELECT user FROM members WHERE org=? AND role='owner' ORDER BY user",
                        cfg["org"],
                    )
                    require(owner, "missing_owner")
                    kid, value = issue(
                        db,
                        cfg["org"],
                        owner[0],
                        name,
                        "service",
                        ["read", "run", "artifacts"],
                        time.time() + 3600,
                    )
                    if path.exists():
                        old = digest(read_secret(path, None))
                        require(
                            not db.one(
                                "SELECT 1 FROM credentials WHERE hash=? AND revoked IS NULL", old
                            ),
                            "probe_pending",
                        )
                        path.unlink()
                    save(path, value)
                    return {"hash": digest(value), "id": kid}
            finally:
                db.db.close()

    def boot(self):
        state = self.state
        active = state["proposal"]
        mode = "testing" if state["action"] == "deploy" else "locked"
        probe = self.make_probe() if mode == "testing" else state.get("probe")
        self.update(step="booting", active=active, generation=uid(), mode=mode, probe=probe)
        self.launch()

    def launch(self):
        if self.live():
            self.check_service()
            return
        candidate = reopen(self.state["active"], self.pin)
        runtime = candidate.install(self.root)
        with self.ports.bind() as sockets:
            fds = [sock.fileno() for sock in sockets]
            with (self.root / "logs" / (self.state["generation"] + ".log")).open("ab") as log:
                process = subprocess.Popen(
                    [
                        runtime,
                        "-IB",
                        "-m",
                        "ios_replay.cloud.beta.service",
                        "serve",
                        self.root,
                        self.state["generation"],
                        *map(str, fds),
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=log,
                    start_new_session=True,
                    pass_fds=fds,
                    env={
                        k: os.environ[k]
                        for k in ("PATH", "HOME", "LANG", "TMPDIR")
                        if k in os.environ
                    },
                )
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            if process.poll() is not None:
                break
            # live() briefly takes the writer lock on a cold volume. Wait for
            # this generation's first sample before probing the child's lock.
            if status.local(self.root, self.config, self.state)["observed"] and self.live():
                self.check_service()
                return process
            time.sleep(0.15)
        raise ReplayError("startup_failed", "Check the candidate's private startup log.", 409)

    def check_service(self):
        current = self.view()["observed"]
        active = self.state["active"]
        require(
            self.live() and current and current["intact"] and current["api"] == active["revision"],
            "unreachable",
        )
        try:
            with httpx.Client(trust_env=False, follow_redirects=False, timeout=10) as http:
                for port in (self.ports.owner, self.ports.client):
                    origin = f"http://127.0.0.1:{port}"
                    home = http.get(origin + "/")
                    require(
                        home.status_code == 200 and digest(home.content) == active["index"],
                        "stale_console",
                    )
                    require(http.get(origin + "/v1/health").status_code == 401, "access_mismatch")
                require(
                    http.get(f"http://127.0.0.1:{self.ports.worker}/v1/health").status_code == 403,
                    "access_mismatch",
                )
        except httpx.HTTPError as exc:
            raise ReplayError("unreachable", "Loopback origin unavailable.", 409) from exc

    def activated(self):
        self.check_service()
        issued = self.state["probe"]["id"] if self.state["action"] == "deploy" else None
        with volumes.reader(self.folder) as db:
            after = volumes.audit(self.folder, db, issued_probe=issued)
        before = self.state["comparison"]
        # Ignore only the newly minted probe. Rights, revocations and worker
        # budgets must still match the stopped volume after the actual boot.
        require(after == before, "recovery_mismatch")
        self.update(
            ready_at=self.state.get("ready_at") or time.time(),
            checks=self.state["checks"]
            | {"listeners": True, "copy": True, "history": True, "permissions": True},
        )
        if self.state["action"] == "deploy":
            self.update(step="probe", mode="testing", status="testing", checked_at=time.time())
            return
        if self.state["action"] == "restart" and self.proved(self.state["requested"]):
            self.complete("verified", "open", good=self.state["active"])
            return
        self.complete(
            "rolled_back",
            "open",
            self.state.get("cause"),
            good=self.state["active"],
            verified_checks=self.state.get("proofs", {}).get(self.state["active"]["revision"], {}),
            previous=self.state.get("source")
            if self.state["action"] == "rollback"
            else self.state.get("previous"),
        )

    def finish(self, path):
        if self.state["step"] == "idle" and self.state["status"] == "verified":
            return
        require(self.state["step"] == "probe" and path is not None, "probe_pending")
        try:
            self.check_service()
            with volumes.reader(self.folder) as db:
                checks = validate_proof(
                    private_json(path), self.state, read_secret(self.root / "probe.key", None), db
                )
                if expected := self.config.get("origin_sha256"):
                    require(checks["origin_sha256"] == expected, "wrong_client_origin")
                volumes.idle(db)
            self.update(checks=self.state["checks"] | checks)
        except (ReplayError, ValueError, OSError) as exc:
            if isinstance(exc, ReplayError) and exc.code == "busy":
                raise
            self.abort("probe_failed")
            raise ReplayError(
                "probe_failed", "Probe rejected. Inspect the local deployment receipt.", 409
            ) from exc
        self.complete(
            "verified",
            "open",
            good=self.state["active"],
            previous=(
                self.state.get("good")
                if self.state.get("good") != self.state["active"]
                else self.state.get("previous")
            ),
            verified_checks=self.state["checks"],
            proofs=self.state.get("proofs", {}) | {self.state["requested"]: self.state["checks"]},
        )

    def rollback(self):
        previous = self.state.get("previous")
        require(previous and previous != self.state.get("active"), "no_previous_release")
        self.start_attempt(
            "rollback",
            previous["revision"],
            proposal=previous,
            step="drain",
            mode="drain",
            cause=None,
        )
        self.resume()

    def abort(self, cause="aborted"):
        state = self.state
        require(state["step"] != "idle" and state["action"] != "recover", "no_pending_deployment")
        if (
            state["step"] in ("preparing", "drain")
            and state.get("good")
            and self.live()
            and state.get("active") == state.get("good")
        ):
            self.complete("failed", "open", cause)
            return
        if not state.get("good"):
            self.complete("failed", "locked", cause)
            return
        elapsed = state.get("downtime", 0)
        if state.get("ready_at") and state.get("stopped_at"):
            elapsed += max(0, state["ready_at"] - state["stopped_at"])
        self.update(
            action="recover",
            step="drain",
            mode="drain",
            proposal=state["good"],
            cause=cause,
            downtime=elapsed,
            stopped_at=None if state.get("ready_at") else state.get("stopped_at"),
            ready_at=None,
        )
        self.resume()

    def proved(self, revision):
        checks = self.state.get("proofs", {}).get(revision, {})
        return all(checks.get(name) is True for name in CHECKS)

    def restart(self):
        good = self.state.get("good")
        require(good and good == self.state.get("active"), "no_verified_release")
        require(self.proved(good["revision"]), "missing_proof")
        require(self.state["step"] == "idle", "pending_rollout")
        if self.live():
            self.check_service()
            return
        self.start_attempt(
            "restart",
            good["revision"],
            step="stopped",
            proposal=good,
            checks=self.state.get("verified_checks", {}),
        )
        self.observe_outage()
        self.resume()

    def resume(self):
        try:
            if self.state["step"] == "preparing":
                self.prepare()
            if self.state["step"] == "drain":
                self.drain()
            if self.state["step"] == "stopped":
                self.snapshot()
            if self.state["step"] == "checked":
                self.boot()
            if self.state["step"] == "booting":
                self.launch()
                self.activated()
            if self.state["step"] == "probe" and not self.live():
                if self.state.get("ready_at"):
                    self.service_restored()
                self.observe_outage()
                self.update(generation=uid())
                self.launch()
                self.service_restored()
        except (ReplayError, OSError, ValueError, sqlite3.Error) as exc:
            code = exc.code if isinstance(exc, ReplayError) else "storage_error"
            if code == "busy":
                self.update(reason=code)
            elif self.state["step"] == "preparing":
                self.complete("failed", self.state["mode"], code)
            elif self.state["action"] == "deploy" and self.state.get("good"):
                self.abort(code)
            else:
                self.update(mode="locked", status="maintenance", reason=code)
            if isinstance(exc, ReplayError):
                raise
            raise ReplayError(code, "Inspect the deployment journal and storage.", 409) from exc


def execute(args, root):
    os.umask(0o077)
    if args.verb != "maintain" and (
        getattr(args, "apply", False) or getattr(args, "dry_run", False)
    ):
        raise ReplayError("usage", "Use --apply or --dry-run with beta maintain only.")
    if args.verb in ("prepare-move", "export-move", "import-move"):
        from . import handover

        return handover.execute(args, root)
    if args.verb == "supervise":
        from .supervisor import supervise

        return supervise(root)
    if args.verb in ("init", "adopt"):
        return init(root, args)
    if args.verb == "status":
        return Target(root).view()
    if not (root / INSTANCE).is_file():
        raise ReplayError("unmanaged_volume", "Use beta init first.")
    with exclusive(root):
        target = Target(root)
        if args.verb == "maintain":
            from .maintenance import maintain

            return maintain(target, apply=args.apply)
        if args.verb == "publish":
            require(
                target.state["step"] == "idle"
                and args.revision
                and REVISION.fullmatch(args.revision),
                "expected_revision",
            )
            target.update(
                status="published", requested=args.revision, reason=None, checked_at=time.time()
            )
        elif args.verb == "deploy":
            target.deploy(args.release, args.revision)
        elif args.verb == "finish":
            from .maintenance import after_deploy

            pending = target.state["step"] == "probe"
            target.finish(args.proof)
            if pending:
                after_deploy(target)
        elif args.verb == "rollback":
            target.rollback()
        elif args.verb == "abort":
            target.abort()
        elif args.verb == "stop":
            if target.state["step"] == "idle":
                target.start_attempt(
                    "stop", target.state.get("requested"), step="drain", mode="drain"
                )
            require(target.state["action"] == "stop", "pending_rollout")
            target.resume()
        elif args.verb == "start":
            target.restart()
        elif args.verb == "resume":
            target.resume()
        return target.view()
