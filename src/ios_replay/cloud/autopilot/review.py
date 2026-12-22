"""Portable, inert review page for the local files of a single mission."""

from __future__ import annotations

import re
from html import escape
from pathlib import Path
from string import Template

from .diagnosis import describe_incident
from .spec import BUILD_CATEGORIES

TEMPLATE = Path(__file__).parents[2] / "templates" / "mission.html"
PROVIDERS = {"ios": "iPhone", "android": "Android", "vm": "Machine virtuelle"}
READABLE = {".json", ".txt", ".diff", ".mp4", ".png", ".jpg", ".jpeg"}
STATES = {
    "running": "En cours",
    "stopping": "Restitution en cours",
    "needs_repair": "Correction attendue",
    "succeeded": "Réussie",
    "failed": "Échec",
    "stopped": "Arrêté",
    "blocked": "Bloquée",
    "cancelled": "Annulée",
    "expired": "Budget atteint",
    "outcome_unknown": "Effet inconnu",
    "passed": "Tests réussis",
    "tested_failed": "Échec des tests",
    "build_failed": "Échec de compilation",
    "duration_budget": "Durée maximale atteinte",
    "attempts_budget": "Nombre maximal d’essais atteint",
    "minutes_budget": "Budget de minutes atteint",
    "return_unconfirmed": "Restitution à confirmer",
}


def text(value):
    return escape(str(value))


def expected(value):
    if not isinstance(value, dict):
        return str(value)
    target = value.get("target", {})
    name = target.get("text") or target.get("identifier")
    result = [name, "présent" if value.get("present") else "absent"]
    if "selected" in value:
        result.append("sélectionné" if value["selected"] else "non sélectionné")
    if "value" in value:
        result.append(str(value["value"]))
    return " · ".join(part for part in result if part)


def observation(test):
    context = []
    if test.get("last_tap"):
        context.append("Appui sur « " + test["last_tap"] + " »")
    if test.get("last_wait"):
        context.append("« " + test["last_wait"] + " » visible")
    value = {"absent": "absence constatée", "unavailable": "observation impossible"}.get(
        test.get("observation"), str(test.get("actual", ""))
    )
    return " · ".join([*context, value])


def assertions(tests):
    if not tests:
        return '<p class="missing">Aucune assertion confirmée.</p>'
    rows = []
    for test in tests:
        ok = test["passed"]
        actual = test["actual"]
        if ok and actual == test["expected"] and re.fullmatch("[a-f0-9]{64}", str(actual)):
            comparison = "SHA-256 conforme à l’empreinte attendue."
        else:
            comparison = f"Attendu <b>{text(expected(test['expected']))}</b> · Observé <b>{text(observation(test))}</b>"
        rows.append(
            f'<li><span class="{"ok" if ok else "bad"}">{"OK" if ok else "Échec"}</span>'
            f"<div><strong>{text(test['label'])}</strong>"
            f"<small>{comparison}</small></div></li>"
        )
    return '<ul class="checks">' + "".join(rows) + "</ul>"


def primary(obj):
    """Keep the same primary evidence in the local review and in MCP responses."""
    return (
        obj["name"].endswith((".mp4", ".diff", ".txt"))
        or obj["name"] in ("report.json", "assertions.json")
        or obj["kind"] in ("file", "test", "build")
    )


def downloads(run, paths):
    # Paths come exclusively from the validated IDs and file names in collect().
    main, extra = [], []
    movie = run.get("video") or {}
    player = ""
    for missing in run.get("missing", []):
        main.append(f'<li class="missing">{text(missing)} · Fichier manquant</li>')
    for item in run["artifacts"]:
        name = item["name"]
        if item["id"] not in paths:
            main.append(f'<li class="missing">{text(name)} · Vérification impossible</li>')
            continue
        path = text(paths[item["id"]])
        # Some browsers open local links even with download. Leave active formats inert.
        extension = Path(name).suffix.lower()
        if extension in READABLE:
            title = f'<a href="{path}" target="_blank" rel="noopener noreferrer">{text(name)}</a>'
        elif not extension and item["sha256"] == run.get("build_sha256"):
            title = f'<a href="{path}" download>{text(name)}</a>'
        else:
            title = f'<strong>{text(name)}</strong><code class="path">{path}</code>'
        link = f'<li>{title}<code title="SHA-256">{text(item["sha256"])}</code></li>'
        if (
            name.endswith(".mp4")
            and name == movie.get("name")
            and item["sha256"] == movie.get("sha256")
        ):
            player = (
                f'<video playsinline controls preload="metadata" src="{path}" '
                f'aria-label="Vidéo {text(PROVIDERS.get(run["provider"], ""))} '
                f'· Essai {text(run["attempt"])}"></video>'
            )
        if primary(item):
            main.append(link)
        else:
            extra.append(link)
    links = '<ul class="files">' + "".join(main) + "</ul>" if main else ""
    if extra:
        links += (
            f"<details><summary>Autres fichiers ({len(extra)})</summary>"
            f'<ul class="files">{"".join(extra)}</ul></details>'
        )
    if not links:
        links = '<p class="missing">Aucun fichier disponible lors de la collecte.</p>'
    return player, links


def build_location(run):
    location = run.get("location")
    if run.get("error") != "build_failed" or not location:
        return ""
    category = BUILD_CATEGORIES.get(location.get("category"))
    position = f"ligne {location['line']}, colonne {location['column']}"
    return " · ".join(part for part in (category, location["path"], position) if part)


def attempt(run, paths):
    player, links = downloads(run, paths)
    tests = run.get("assertions") or []
    passed = sum(t["passed"] is True for t in tests)
    state = run.get("error") or run.get("state") or "À vérifier"
    score = f"{passed}/{len(tests)}" if tests else "—"
    color = "ok" if state == "passed" and tests and passed == len(tests) else "bad"
    fields = (
        ("Révision", "revision"),
        ("Build", "build_sha256"),
        ("Test", "test_sha256"),
        ("Bail", "lease"),
        ("Session", "session"),
    )
    facts = "".join(
        f"<dt>{label}</dt><dd><code>{text(run[key])}</code></dd>"
        for label, key in fields
        if run.get(key)
    )
    proof = (
        f"<details><summary>Références de l’essai</summary><dl>{facts}</dl></details>"
        if facts
        else ""
    )
    location = build_location(run)
    diagnostic = f'<p class="missing">{text(location)}</p>' if location else ""
    if incident := run.get("diagnosis"):
        diagnostic += f'<p class="missing">{text(describe_incident(incident))}</p>'
    if pending := run.get("unobserved"):
        diagnostic += f'<p class="missing">{text(pending["label"])} · {text(expected(pending["expected"]))} · {text(observation(pending))}</p>'
    return (
        f"<article><header><div><h3>Essai {text(run['attempt'])}</h3>"
        f"<small>{text(STATES.get(state, state))} · {text(run.get('minutes', 0))} min</small>"
        f'</div><strong class="{color}">{score}</strong></header>{player}'
        f"{diagnostic}{assertions(tests)}{links}{proof}</article>"
    )


def render_review(detail, files, manifest, checksum):
    """Build from the same snapshot as the manifest. Never inline file data or event logs."""
    paths = {f["artifact"]: f["path"] for f in files}
    sections = []
    for provider in dict.fromkeys(r["provider"] for r in detail["runs"]):
        runs = [r for r in detail["runs"] if r["provider"] == provider]
        runs.sort(key=lambda r: r["attempt"])
        title = PROVIDERS.get(provider, provider)
        model = next((r for r in runs if r.get("model")), {})
        device = model.get("model", "")
        if device and provider in ("ios", "android") and model.get("system"):
            system = "iOS" if provider == "ios" else "Android"
            device += f" · {system} {model['system']}"
        sections.append(
            f"<section><header><h2>{text(title)}</h2><small>{text(device)}</small></header>"
            '<div class="runs">' + "".join(attempt(r, paths) for r in runs) + "</div></section>"
        )
    state = detail["state"]
    return (
        Template(TEMPLATE.read_text(encoding="utf-8"))
        .substitute(
            title=text(detail.get("name") or "Mission"),
            mid=text(detail["id"]),
            state=text(STATES.get(state, state)),
            minutes=text(detail["minutes"]),
            count=len(files),
            returned="Ressources libérées" if detail["clean"] else "Restitution à confirmer",
            runs="".join(sections),
            manifest=text(manifest),
            checksum=text(checksum),
        )
        .encode()
    )
