"""Persist the minimum incident context on the affected mobile run, before cleanup."""

from __future__ import annotations

# Only the machine's application-state receipt is authoritative. Never infer a crash
# from a missing assertion, an unresponsive worker, or another platform's failure.
INCIDENTS = {
    "crashed": (
        "Crash confirmé",
        "Examinez le rapport de crash du build testé et le dernier geste confirmé.",
    ),
    "anr": (
        "Application bloquée (ANR)",
        "Vérifiez les opérations bloquantes sur le fil principal Android.",
    ),
    "unexpected_exit": (
        "Arrêt inattendu sans crash confirmé",
        "Vérifiez les journaux de sortie et la pression mémoire avant de conclure.",
    ),
}
ACTIONS = {
    "launch": "lancement",
    "record": "début de l’enregistrement",
    "tap": "appui",
    "long_press": "appui long",
    "swipe": "balayage",
    "scroll": "défilement",
    "type": "saisie",
    "key": "clavier",
    "wait": "attente d’un élément",
    "assert": "vérification",
    "screenshot": "capture",
    "appearance": "changement de thème",
    "rotate": "rotation",
    "location": "changement de position",
    "permission": "demande d’autorisation",
    "encode": "fin de l’enregistrement",
    "report": "rapport",
}


def capture(ctx, run, job, code):
    """Called for a failed order on this run. Retain neither error text nor typed values."""
    if (
        run["provider"] not in ("ios", "android")
        or code not in INCIDENTS
        or (code == "anr" and run["provider"] != "android")
        or job["state"] != "done"
        or job["operation"] not in ACTIONS
        or not job["ended"]
        or not job["status"]
        or not 400 <= job["status"] <= 599
        or "incident" in ctx
    ):
        return False
    ctx["incident"] = {
        "code": code,
        "action": job["operation"],
        "at": job["ended"],
        "receipt": job["id"],
        "step": run["step"],
    }
    return True


def diagnose(ctx):
    item = ctx.get("incident")
    if not item:
        return None
    title, hint = INCIDENTS[item["code"]]
    result = {
        **item,
        "title": title,
        "during": ACTIONS[item["action"]],
        "hint": hint,
    }
    # The only labels retained by plan.mobile_receipt are confirmed named selectors
    # from the approved test. No raw action, screen content or worker log is exposed.
    if ctx.get("last_tap"):
        result["last_tap"] = ctx["last_tap"]
    if ctx.get("last_wait"):
        result["last_wait"] = ctx["last_wait"]
    return result


def describe_incident(incident):
    parts = [incident["title"], "détection pendant " + incident["during"]]
    if tap := incident.get("last_tap"):
        parts.append("dernier appui confirmé sur « " + tap + " »")
    return " · ".join(parts) + ". " + incident["hint"]
