"""A portable report with no remote links, secrets, fonts or runtime downloads."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import tempfile
from collections.abc import Iterator
from datetime import datetime
from html import escape
from pathlib import Path
from typing import BinaryIO

from .common import ReplayError
from .journal import CONTENT_TYPES, artifact, describe
from .session import Session

TEMPLATES = Path(__file__).parent / "templates"
ICONS = {
    "phone": "M8 2h8q2 0 2 2v16q0 2-2 2H8q-2 0-2-2V4q0-2 2-2M10 5h4M11 19h2",
    "download": "M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4",
    "tap": "M9 10V5a2 2 0 0 1 4 0v7-3l6 2q2 1 1 5l-2 5H9l-6-8a2 2 0 0 1 3-2l3 3z",
    "swipe": "M4 12h16M8 8l-4 4 4 4m8-8 4 4-4 4",
    "type": "M4 4h16v4m-8-4v16m-4 0h8M4 5v3",
    "camera": "M3 7h4l2-3h6l2 3h4v13H3zM16 13a4 4 0 1 1-8 0 4 4 0 1 1 8 0",
    "check": "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M8 12l3 3 5-6",
    "alert": "M12 3 2 21h20zM12 10v4m0 3v.2",
    "event": "M4 5h16M4 12h16M4 19h9",
    "play": "M6 4v16l13-8z",
}
LABELS = {
    "create": "Création de l’appareil",
    "boot": "Démarrage",
    "install": "Installation",
    "uninstall": "Désinstallation",
    "appearance": "Apparence",
    "location": "Position GPS",
    "permission": "Autorisation",
    "rotate": "Rotation",
    "launch": "Lancement",
    "stop": "Arrêt de l’application",
    "reset": "Réinitialisation",
    "inspect": "Inspection de l’interface",
    "tap": "Toucher",
    "long_press": "Appui long",
    "swipe": "Glissement",
    "scroll": "Défilement",
    "wait": "Vérification",
    "type": "Saisie",
    "key": "Clavier",
    "screenshot": "Capture",
    "record_start": "Début de la vidéo",
    "record_stop": "Fin de la vidéo",
    "record_aborted": "Vidéo interrompue",
    "replay_failed": "Échec du rejeu",
    "shutdown": "Arrêt de l’appareil",
    "error": "Erreur",
    "exit": "Fin du processus",
    "diagnosis": "Diagnostic reçu",
    "destroy": "Suppression de l’appareil",
    "cleanup": "Nettoyage",
}


def icon(key: str) -> str:
    return f'<svg aria-hidden="true" viewBox="0 0 24 24"><path d="{ICONS[key]}"/></svg>'


def attribute(value: object) -> str:
    return escape(str(value), quote=True)


def elapsed(seconds: float) -> str:
    tenths = round(seconds * 10)
    return f"{tenths // 600:02d}:{tenths // 10 % 60:02d}.{tenths % 10}"


def caption(event: dict) -> tuple[str, str]:
    step = event.get("step", {})
    op = event["op"]
    symbol = {
        "long_press": "tap",
        "scroll": "swipe",
        "key": "type",
        "wait": "check",
        "screenshot": "camera",
        "record_start": "play",
        "record_stop": "play",
        "launch": "play",
    }.get(op, op)
    note = event.get("bundle", "")
    if target := step.get("target"):
        note = (
            target.get("text") or target.get("identifier") or f"{target['x']:g}, {target['y']:g} pt"
        )
    elif op == "type":
        note = "masquée" if step.get("sensitive") else f"{len(step.get('text', ''))} caractères"
    elif op == "key":
        note = {
            "return": "Retour",
            "delete": "Effacer",
            "space": "Espace",
            "back": "Précédent",
            "home": "Accueil",
            "recents": "Applications récentes",
        }.get(step.get("key"), "")
    elif op in ("scroll", "swipe"):
        note = {
            "up": "vers le haut",
            "down": "vers le bas",
            "right": "vers la droite",
            "left": "vers la gauche",
        }.get(step.get("direction"), "personnalisé")
    elif op == "screenshot":
        note = step.get("format", "png").upper()
        if width := event.get("width"):
            note += f" · {width} px"
    elif op == "create":
        note = event.get("model", "")
    text = f"<b>{attribute(LABELS.get(op, op))}</b>"
    if note:
        text += " " + attribute(str(note)[:220])
    if error := event.get("error"):
        symbol = "alert"
        detail = error["message"]
        if op == "exit":
            crash = event.get("crash") or {}
            if crash.get("source") == "stderr":
                detail = "L’app a signalé une erreur fatale sur stderr avant de s’arrêter."
            elif crash.get("source") == "ips":
                detail = "Rapport iOS · " + detail
            elif error["code"] == "unexpected_exit":
                detail = "Arrêt inattendu. Aucun rapport de crash disponible."
        text += f"<small>{attribute(error['code'])} · {attribute(detail[:600])}</small>"
    return icon(symbol if symbol in ICONS else "event"), text


def rows(events: list[dict], clips: dict[str, dict]) -> str:
    tag = None
    marks = iter(())
    result = []
    origin = events[0]["at_ms"] if events else 0
    for event in events:
        if event["op"] == "record_start":
            tag = event["recording"]
            marks = iter(clips.get(tag, {}).get("events", []))
        mark = next(marks, None) if "step" in event else None
        if event["op"] == "record_stop":
            tag = None
        symbol, text = caption(event)
        classes = "event bad" if "error" in event else "event"
        tag_name = "button" if mark else "div"
        seconds = mark["video_time"] if mark else (event["at_ms"] - origin) / 1000
        attrs = (
            f'data-clip="clip-{tag}" data-seek="{seconds}" title="Rejoindre la vidéo à {elapsed(seconds)}"'
            if mark
            else ""
        )
        duration = event.get("duration_ms", 0)
        cost = f"{duration} ms" if duration < 1000 else f"{duration / 1000:.1f} s"
        # Session-time rows are prefixed with +. Video rows seek in the edited timebase.
        label = elapsed(seconds) if mark else f"+{seconds:.1f} s"
        result.append(
            f'<{tag_name} {attrs} class="{classes}"><time>{label}</time>{symbol}<span>{text}</span><span class="ms">{cost}</span></{tag_name}>'
        )
    return "".join(result)


def videos(folder: Path, clips: dict[str, dict]) -> Iterator[str | Path]:
    if not clips:
        yield '<p class="empty">Aucune vidéo finalisée pour cette session.</p>'
    for i, (tag, info) in enumerate(clips.items()):
        movie = artifact(folder, info["video"]["name"])
        thumb = artifact(folder, info["thumbnail"]["name"])
        hidden = "hidden" if i else ""
        fmt = f"{info['width']} × {info['height']} · H.264"
        duration = f"{info['duration']:.1f} s · {info['fps']:g} i/s"
        yield (
            f'<video id="clip-{tag}" {hidden} aria-label="Vidéo {i + 1}" controls playsinline preload="metadata" '
            f'data-format="{fmt}" data-duration="{duration}" data-name="{attribute(movie.name)}" poster="'
        )
        yield thumb
        yield '" src="'
        yield movie
        yield '">La lecture vidéo est indisponible.</video>'


def gallery(shots: list[Path]) -> Iterator[str | Path]:
    for i, image in enumerate(shots, 1):
        yield f'<button type="button" aria-label="Agrandir la capture {i}"><img alt="Capture {i}" data-name="{attribute(image.name)}" loading="lazy" src="'
        yield image
        yield f'"><span class="index">{i:02d}</span></button>'


def embed(stream: BinaryIO, path: Path) -> None:
    stream.write(f"data:{CONTENT_TYPES[path.suffix]};base64,".encode())
    with path.open("rb") as src:
        while chunk := src.read(3 * 65536):
            stream.write(base64.b64encode(chunk))


def render(folder: Path, info: dict, events: list[dict], destination: Path) -> None:
    script = (TEMPLATES / "report.js").read_text()
    template = (TEMPLATES / "report.html").read_text()
    clips = {}
    for path in sorted(folder.glob("video-*.json")):
        if not re.fullmatch(r"video-\d+\.json", path.name) or path.is_symlink():
            continue
        meta = json.loads(path.read_text())
        clips[path.stem.split("-")[1]] = meta
    shots = [
        artifact(folder, p.name)
        for p in sorted(folder.glob("screen-*"))
        if p.suffix in {".jpg", ".png"}
    ]
    errors = sum("error" in event for event in events)
    actions = sum("step" in event for event in events)
    bundle = info.get("bundle") or next(
        (e["bundle"] for e in reversed(events) if e.get("bundle")), ""
    )
    title = info.get("name") or bundle.split(".")[-1] or "Appareil"
    stamp = datetime.fromtimestamp(info["created"]).astimezone()
    month = [
        "janv.",
        "févr.",
        "mars",
        "avr.",
        "mai",
        "juin",
        "juil.",
        "août",
        "sept.",
        "oct.",
        "nov.",
        "déc.",
    ][stamp.month - 1]
    description = f"{stamp.day} {month} {stamp.year} · {stamp:%H h %M %Z}"
    metrics = []
    for symbol, count, label in [
        ("event", actions, "action"),
        ("camera", len(shots), "capture"),
        ("alert" if errors else "check", errors, "erreur"),
    ]:
        cls = "metric bad" if symbol == "alert" else "metric"
        phrase = f"{count} {label}" + ("s" if count > 1 else "")
        if count == 0 and label == "erreur":
            phrase = "Aucune erreur"
        metrics.append(f'<span class="{cls}">{icon(symbol)}<strong>{phrase}</strong></span>')
    chooser = ""
    if len(clips) > 1:
        options = "".join(
            f'<option value="clip-{k}">Vidéo {i}</option>' for i, k in enumerate(clips, 1)
        )
        chooser = f'<select id="chooser" aria-label="Choisir la vidéo">{options}</select>'
    elif clips:
        chooser = "MP4"
    boot = f"Appareil prêt en {info['ready_ms'] / 1000:.1f} s" if info.get("ready_ms") else ""
    contents = {
        "title": attribute(title),
        "bundle": attribute(bundle),
        "model": attribute(info.get("model", "iPhone")),
        "system": attribute(
            "Android " + info["android"] if info.get("android") else "iOS " + info.get("ios", "")
        ),
        "script": script,
        "date": attribute(description),
        "digest": base64.b64encode(hashlib.sha256(script.encode()).digest()).decode(),
        "metrics": "".join(metrics),
        "shots": gallery(shots),
        "hide_gallery": "hidden" if not shots else "",
        "players": videos(folder, clips),
        "chooser": chooser,
        "format": "",
        "duration": "",
        "error_count": str(errors),
        "events": rows(events, clips),
        "sid": attribute(info["id"]),
        "boot": boot,
        "phone": icon("phone"),
        "download": icon("download"),
    }
    # Interpolate only the original template, never text from the tested app.
    with destination.open("wb") as stream:
        for i, part in enumerate(re.split(r"{{(\w+)}}", template)):
            part = contents[part] if i % 2 else part
            if isinstance(part, str):
                stream.write(part.encode())
            else:
                for piece in part:
                    if isinstance(piece, Path):
                        embed(stream, piece)
                    else:
                        stream.write(piece.encode())


def report(s: Session) -> dict:
    if s.recorder:
        raise ReplayError(
            "recording_active", "Finish the recording before generating the report.", 409
        )
    if s.active:
        s.logs()
    s.journal.flush()
    required = sum(
        p.stat().st_size for p in s.files.iterdir() if p.suffix in {".jpg", ".png", ".mp4"}
    )
    s.check_space(required * 4 // 3 + 128 * 1024)
    with tempfile.NamedTemporaryFile(dir=s.work, delete=False) as f:
        temp = Path(f.name)
    try:
        render(s.files, s.info(), s.journal.events, temp)
        s.check_space()
        result = s.files / "report.html"
        temp.replace(result)
        return {"artifact": describe(result), "errors": sum("error" in e for e in s.journal.events)}
    finally:
        temp.unlink(missing_ok=True)
