"""Last known worker capabilities and tenant-local incident intervals, on the 0.7 journal."""

from __future__ import annotations

import json
import time

from .._native import backend
from ..common import ReplayError
from .budget import PROFILES
from .protocol import OFFLINE, Placement
from .scheduler import describe_worker, free_slots, last_session, qualified, reason, select


def observe_session(db, row, heartbeat):
    # Keep the new field outside the stored 0.7 Capacity document for rollback.
    if (heartbeat.graphical_session is not None or row["boot"] != heartbeat.boot) and last_session(
        db, row
    ) != heartbeat.graphical_session:
        db.event(
            row["org"],
            "worker",
            "worker.graphical_session",
            row["id"],
            open=heartbeat.graphical_session,
        )
    if heartbeat.graphical_session is False:
        heartbeat.capacity.devices.pop("ios", None)
        heartbeat.capacity.providers = [p for p in heartbeat.capacity.providers if p.id != "ios"]


def describe(db, row, policy, remaining, *, barrier=None):
    """Use the placement decision for each default profile. Slots are shared."""
    info = describe_worker(db, row)
    engines = qualified(info)
    gui = last_session(db, row) if info.get("system", "").startswith("Darwin") else None
    last_ios = (
        db.one(
            """SELECT max(j.ended) FROM jobs j JOIN leases l ON j.lease=l.id
        WHERE j.worker=? AND j.org=? AND l.provider='ios' AND j.state='done'
        AND j.status BETWEEN 200 AND 299 AND j.method='POST'
        AND (j.path LIKE '%/actions' OR j.path LIKE '%/launch' OR j.path LIKE '%/replay')""",
            row["id"],
            row["org"],
        )[0]
        if gui is not None or "ios" in engines
        else None
    )
    blocked = reason(info, time.time()) or barrier
    free = max(0, info["capacity"] - info["active"])
    if not blocked:
        if not free:
            blocked = "busy"
        elif not remaining:
            blocked = "quota"
    admission = {}
    allowed = json.loads(policy["providers"])
    for kind in PROFILES:
        if kind not in allowed:
            admission[kind] = "disabled"
        elif kind == "ios" and gui is False and info["state"] != "offline":
            admission[kind] = "graphical_session"
        elif kind not in engines:
            admission[kind] = "unqualified"
        elif blocked:
            admission[kind] = blocked
        else:
            try:
                select(db, row["org"], Placement(host=row["id"], provider=kind))
                admission[kind] = None
            except ReplayError as exc:
                admission[kind] = getattr(exc, "reason", exc.code)
    if not blocked and all(admission.values()):
        blocked = next((admission[k] for k in engines if k in allowed), "disabled")
    if gui is False and blocked == "unqualified":
        blocked = "graphical_session"
    available, by_provider = free_slots(db, row, admission, 0 if blocked else min(remaining, free))
    return {
        **info,
        "connected_since": db.one(
            """SELECT max(at) FROM events WHERE org=? AND target=? AND event='worker.online'""",
            row["org"],
            row["id"],
        )[0]
        if info["state"] not in ("revoked", "offline")
        else None,
        "graphical_session": gui,
        "last_ios_command": last_ios,
        "qualified": engines,
        "available": available,
        "by_provider": by_provider,
        "reason": blocked,
        "admission": admission,
    }


def observe(db, wid, *, disconnected=False):
    """Record a change in the transaction that observed it. Repeat signals are silent."""
    row = db.one("SELECT * FROM workers WHERE id=?", wid)
    info = describe_worker(db, row)
    cause = "offline" if disconnected else reason(info, time.time())
    if not cause and info["capacity"] > info["active"]:
        # Report persistent placement failures (not normal occupation) in the journal.
        policy = db.one("SELECT * FROM organizations WHERE id=?", row["org"])
        block = describe(db, row, policy, 1)["reason"]
        if block in ("disk", "memory", "cpu", "owner_budget", "unsupported_profile"):
            cause = block
    if cause == "unqualified" and last_session(db, row) is False:
        cause = "graphical_session"
    last = db.one(
        """SELECT detail FROM events WHERE org=? AND target=? AND event='worker.availability'
           ORDER BY seq DESC LIMIT 1""",
        row["org"],
        wid,
    )
    if (json.loads(last["detail"])["reason"] if last else None) == cause:
        return
    db.event(
        row["org"],
        "scheduler",
        "worker.availability",
        wid,
        reason=cause,
        last_seen=info["last_seen"],
        active=info["active"],
        pending_uploads=info.get("pending_uploads"),
        providers=qualified(info),
    )


def missed_signal(db, row, now):
    # A heartbeat can beat the periodic timeout check to a gap, also after a server crash.
    if row["seen"] and row["seen"] <= now - OFFLINE and not row["revoked"]:
        observe(db, row["id"], disconnected=True)


def intervals(db, org, worker=None, limit=100):
    """Pair transitions before limiting. Include affected jobs even after worker retirement."""
    now = time.time()
    if backend is not None:
        return json.loads(
            backend.incident_intervals(db.db, org, now, max(1, min(250, limit)), worker)
        )
    rows = db.all(
        """WITH changes AS (
            SELECT seq,at,target,detail,lead(at) OVER (PARTITION BY target ORDER BY seq) AS ended
            FROM events WHERE org=? AND event='worker.availability' AND (? IS NULL OR target=?)
        )
        SELECT c.*,w.name FROM changes c JOIN workers w ON w.id=c.target AND w.org=?
        WHERE json_extract(c.detail,'$.reason') IS NOT NULL ORDER BY seq DESC LIMIT ?""",
        org,
        worker,
        worker,
        org,
        max(1, min(250, limit)),
    )
    result = []
    for row in rows:
        end = row["ended"] or now
        affected = db.all(
            """SELECT id FROM leases WHERE org=? AND worker=? AND scheduled<=?
            AND (ended IS NULL OR ended>=?) ORDER BY scheduled DESC LIMIT 16""",
            org,
            row["target"],
            row["at"],
            row["at"],
        )
        uncertain = db.one(
            """SELECT count(*) FROM jobs WHERE org=? AND worker=? AND state='unknown'
               AND ended BETWEEN ? AND ?""",
            org,
            row["target"],
            row["at"],
            end,
        )[0]
        result.append(
            {
                **json.loads(row["detail"]),
                "worker": row["target"],
                "name": row["name"],
                "started": row["at"],
                "ended": row["ended"],
                "seconds": round(max(0, end - row["at"]), 3),
                "outcome_unknown": uncertain,
                "requests": [lease["id"] for lease in affected],
            }
        )
    return result


CAUSES = {
    "awaiting_inventory": "premier inventaire attendu",
    "offline": "contact perdu",
    "revoked": "accès révoqué",
    "draining": "maintenance du poste",
    "maintenance": "maintenance du serveur",
    "paused": "pause sur le poste",
    "graphical_session": "ouvrir la session graphique du Mac",
    "hours": "hors horaires",
    "battery": "alimentation insuffisante",
    "energy": "durée active quotidienne atteinte",
    "power_unknown": "alimentation inconnue",
    "disk": "espace disque insuffisant",
    "storage_unavailable": "volume du serveur indisponible",
    "owner_budget": "plafond du poste atteint",
    "cpu": "cœurs insuffisants",
    "memory": "mémoire insuffisante",
    "busy": "places occupées",
    "disabled": "désactivé pour cette équipe",
    "unsupported_profile": "profil indisponible",
    "capacity": "ressources insuffisantes",
    "quota": "quota de sessions atteint",
    "unqualified": "moteur non qualifié",
    "degraded": "inventaire à vérifier",
}


def render(result):
    """Human-readable terminal view. --json always preserves the complete API result."""
    from datetime import datetime

    def stamp(value):
        return (
            datetime.fromtimestamp(value).astimezone().isoformat(timespec="seconds")
            if value
            else "—"
        )

    def label(reason):
        return CAUSES.get(reason, reason)

    lines = []
    if "incidents" in result:
        if "intervals" not in result:
            return json.dumps(result, indent=2, ensure_ascii=False)
        for event in result["intervals"]:
            end = stamp(event["ended"]) if event["ended"] else "en cours"
            if event["reason"] == "revoked" and not event["ended"]:
                end = "définitif"
            lines.append(
                f"{event['name']} · {event['worker']} · {label(event['reason'])}\n"
                f"  {stamp(event['started'])} → {end}"
                f" · {event['seconds']:.1f} s · baux {event['active']}"
                f" · envois {event['pending_uploads'] if event['pending_uploads'] is not None else '—'}"
                f" · outcome_unknown {event['outcome_unknown']}"
            )
            for jid in event["requests"]:
                lines.append(f"  tapirun job {jid}")
        return "\n".join(lines) or "Aucune interruption enregistrée."
    for host in result.get("hosts", [result]):
        if "available" not in host:
            return json.dumps(result, indent=2, ensure_ascii=False)
        queue = host.get("pending_uploads")
        providers = []
        for kind, cause in host["admission"].items():
            count = host.get("by_provider", {}).get(kind)
            detail = label(cause) if cause else "disponible"
            if not cause and count is not None:
                detail = f"{count} place{'s' if count > 1 else ''}"
            disk = host.get("disk_by_provider", {}).get(kind)
            if disk and disk["state"] != "ok":
                warning = "disque insuffisant" if disk["state"] == "blocked" else "disque bas"
                detail += f" ({warning}, marge {disk['margin_mib']:+d} Mio)"
            providers.append(f"{kind} · {detail}")
        lines.extend(
            (
                f"{host['name']} · {host['id']} · {host['state']} · {label(host['reason']) or 'admissions ouvertes'}",
                f"  Dernier signal {stamp(host['last_seen'])} · connexion {stamp(host['connected_since'])}",
                f"  Places libres {host['available']}/{host['capacity']} · baux {host['active']} · envois {queue if queue is not None else '—'}",
                "  Moteurs qualifiés au dernier signal · "
                + (", ".join(host["qualified"]) or "aucun"),
                "  Places partagées · " + " / ".join(providers),
            )
        )
        if host.get("graphical_session") is not None or "ios" in host["qualified"]:
            gui = {True: "ouverte", False: "fermée", None: "inconnue"}[
                host.get("graphical_session")
            ]
            lines.append(
                f"  Session graphique au dernier signal {gui} · commande iOS réussie {stamp(host.get('last_ios_command'))}"
            )
        if "hosts" not in result:
            lines.extend("  " + line for line in host.get("diagnostics", []))
    return "\n".join(lines) or "Aucune machine enregistrée."
