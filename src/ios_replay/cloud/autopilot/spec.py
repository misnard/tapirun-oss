"""Frozen, owner-supplied tests and sources. Agent edits are literal, reviewable replacements."""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Annotated, Literal, Self

from pydantic import Field, field_validator, model_serializer, model_validator

from ..._native import backend
from ...common import MIB, ReplayError
from ...compute import Command, Digest, Identifier
from ...models import Bundle, Capture, Key, Model, Motion, ProviderName, Selector, Text, Touch, Wait
from ..protocol import Name, digest
from . import _portable
from ._portable import BLANK
from ._portable import source_lines as source_lines

_text = backend or _portable

PathName = Annotated[
    str, Field(min_length=1, max_length=220, pattern=r"^[a-zA-Z0-9_][a-zA-Z0-9_.+/-]*$")
]
Reason = Annotated[str, Field(min_length=1, max_length=400)]
Providers = Annotated[list[ProviderName], Field(min_length=1, max_length=3)]
SourceLine = Annotated[int, Field(ge=1, le=180000)]
SourceContext = Annotated[int, Field(ge=0, le=80)]
SourceSearch = Annotated[str, Field(max_length=120)]
Token = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$")]
Source = Annotated[str, Field(max_length=180000)]
CONFIRMED_TAP = "confirmed · "
BUILD_CATEGORIES = {
    "syntax_error": "Erreur de syntaxe",
    "unknown_symbol": "Symbole introuvable",
    "type_mismatch": "Types incompatibles",
    "type_inference": "Type indéterminé",
    "immutable_value": "Valeur non modifiable",
    "argument_mismatch": "Arguments incompatibles",
    "redeclaration": "Déclaration en double",
}


def confirmed_taps(events, run):
    """The last named taps with worker receipts. Never infer a tap from a dispatch."""
    labels = [
        event["result"].removeprefix(CONFIRMED_TAP)
        for event in events
        if event["run"] == run
        and event["action"] == "tap"
        and event["reason"] == "worker_receipt"
        and event["receipt"]
        and event["result"].startswith(CONFIRMED_TAP)
    ]
    return labels[-12:]


def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )


def fingerprint(obj):
    return digest(canonical(obj))


def validate_path(name):
    path = PurePosixPath(name)
    if (
        path.as_posix() != name
        or path.is_absolute()
        or any(p.startswith(".") or p.endswith(".") for p in path.parts)
    ):
        raise ValueError("Expected a relative project file.")
    return name


def filtered(text):
    """Only explanatory, bounded plain text belongs in the shared event journal."""
    text = re.sub(r"[\x00-\x08\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "", text)
    text = re.sub(r"(?i)\b(?:bearer|password|token|key|secret|code)\s*[:= ]+\s*\S+", "…", text)
    text = re.sub(r"(?:\bhttps?://\S+|[A-Za-z0-9_+/=-]{28,})", "…", text)
    return " ".join(text.split())[:400]


class Limits(Model):
    seconds: int = Field(default=1800, ge=1, le=14400, strict=True)
    minutes: int = Field(default=20, ge=1, le=240, strict=True)
    attempts: int = Field(default=3, ge=1, le=5, strict=True)
    wait: int = Field(default=120, ge=0, le=600, strict=True)


class Assertion(Model):
    op: Literal["assert"]
    label: Name
    target: Selector
    observe: Selector | None = None
    present: bool = True
    value: str | None = Field(default=None, max_length=160)
    selected: bool | None = None

    @model_serializer(mode="wrap")
    def serialize(self, handler):
        # Preserve identities of frozen tests created before diagnostic selectors.
        data = handler(self)
        if self.observe is None:
            data.pop("observe", None)
        return data

    @model_validator(mode="after")
    def unambiguous(self) -> Self:
        if (
            self.target.index is not None
            or (self.observe and self.observe.index is not None)
            or (not self.present and (self.selected is not None or self.value is not None))
        ):
            raise ValueError("Use an explicit assertion selector and expected state.")
        return self


MobileStep = Annotated[
    Touch | Motion | Text | Key | Wait | Capture | Assertion, Field(discriminator="op")
]


class Mobile(Model):
    bundle: Bundle
    scheme: Token
    steps: list[MobileStep] = Field(min_length=1, max_length=80)

    @field_validator("steps")
    @classmethod
    def assertions_required(cls, steps):
        if not any(isinstance(s, Assertion) and s.present for s in steps):
            raise ValueError("Provide at least one positive assertion.")
        if any(isinstance(s, Text) and s.sensitive for s in steps):
            raise ValueError("Use synthetic, non-secret test data only.")
        return steps


class Compute(Model):
    command: Command
    outputs: list[PathName] = Field(min_length=1, max_length=6)
    # A test program emits {"tests":[{"actual":...,"expected":...,"passed":...}]}.
    # A one-shot calculation instead has a frozen digest for each output.
    expected: list[int] | None = Field(None, min_length=1, max_length=100)
    checksums: dict[PathName, Digest] | None = None

    @model_validator(mode="after")
    def checks(self) -> Self:
        if len(set(self.outputs)) != len(self.outputs):
            raise ValueError("Output names must be distinct.")
        for name in self.outputs:
            if "/" in validate_path(name) or len(name) > 126:
                raise ValueError("Keep output files directly in /work.")
        if self.expected:
            if self.checksums or "report.json" not in self.outputs:
                raise ValueError("Require one immutable report.json suite.")
        elif set(self.checksums or {}) != set(self.outputs):
            raise ValueError("Provide a SHA-256 for each output.")
        if self.command.env or self.command.stdin or self.command.timeout_seconds > 120:
            raise ValueError("Use a bounded command without secrets.")
        return self


class Target(Model):
    files: dict[PathName, Source] = Field(default_factory=dict, max_length=60)
    editable: list[PathName] = Field(default_factory=list, max_length=12)
    model: str | None = Field(None, min_length=1, max_length=100)
    system: str | None = Field(None, min_length=1, max_length=100)
    mobile: Mobile | None = None
    compute: Compute | None = None

    def validate_for(self, provider, *, build_only=False):
        if bool(self.compute) != (provider == "vm") or bool(self.mobile) == (provider == "vm"):
            raise ValueError("Use a test plan for the selected provider.")
        seen = set()
        for name in self.files:
            label = validate_path(name).casefold()
            if (
                label in seen
                or "\x00" in self.files[name]
                or any(p.as_posix() in self.files for p in PurePosixPath(name).parents)
            ):
                raise ValueError("Use distinct canonical files.")
            seen.add(label)
        suffix = {"ios": (".swift",), "android": (".kt", ".java"), "vm": (".c", ".h", ".py", ".rs")}
        if any(n not in self.files or not n.endswith(suffix[provider]) for n in self.editable):
            raise ValueError("Only existing application sources may be editable.")
        if self.mobile and not build_only and (not self.editable or not self.files):
            raise ValueError("Provide a trusted template and editable sources.")
        if self.compute and self.compute.checksums and self.editable:
            raise ValueError("A one-shot calculation cannot request a repair.")

    def tests(self):
        plan = self.mobile or self.compute
        locked = {k: v for k, v in self.files.items() if k not in self.editable}
        return fingerprint([plan.model_dump(mode="json"), locked])


class Project(Model):
    name: Name
    request: str = Field(min_length=1, max_length=1000)
    targets: dict[ProviderName, Target] = Field(min_length=1)
    limits: Limits = Field(default_factory=Limits)
    repair: bool = True

    @property
    def build_only(self):
        # A product-only template holds an immutable test plan without any source tree.
        # Derive this flag so existing signatures and project identities never change.
        return not self.repair and all(
            t.mobile and not t.files and not t.editable for t in self.targets.values()
        )

    @model_validator(mode="after")
    def approved(self) -> Self:
        for provider, target in self.targets.items():
            target.validate_for(provider, build_only=self.build_only)
            if self.repair and not target.editable:
                raise ValueError("Specify approved sources for repairs.")
        if len(self.model_dump_json().encode()) > 800000:
            raise ValueError("Limit the source template to 800 KB.")
        return self

    def identity(self):
        return fingerprint(self.model_dump(mode="json"))

    def initial(self):
        return {k: {n: t.files[n] for n in t.editable} for k, t in self.targets.items()}

    def revision(self, sources):
        return fingerprint({k: t.files | sources[k] for k, t in self.targets.items()})


class Registration(Model):
    project: Project
    member: Identifier | None = None


class Start(Model):
    project: Identifier
    providers: Providers
    reason: Reason
    reference: Token = "default"
    limits: Limits | None = None


class Edit(Model):
    provider: ProviderName
    path: PathName
    before: str = Field(min_length=1, max_length=12000)
    after: str = Field(max_length=12000)


AttemptNumber = Annotated[int, Field(ge=1, le=5, strict=True)]
ProposalNumber = Annotated[int, Field(ge=2, le=5)]
Edits = Annotated[list[Edit], Field(min_length=1, max_length=20)]


class Repair(Model):
    attempt: AttemptNumber
    reason: Reason
    edits: Edits


class Proposal(Model):
    """A proposed change can exist even if no device reached the tests."""

    mission: Identifier
    attempt: ProposalNumber
    revision: Digest
    status: Literal["unverified", "failed", "passed"]
    sha256: Digest
    bytes: int = Field(gt=0, strict=True)
    diff: str = Field(min_length=1, repr=False)


def source_name(files, path):
    """Accept an unambiguous basename, never resolve a path on the host."""
    if path in files:
        return path
    matches = [f for f in files if f.rsplit("/", 1)[-1] == path]
    return matches[0] if len(matches) == 1 else None


def spacing_hint(text, before):
    """Locate horizontal whitespace runs without accepting a normalized edit."""
    if not before.strip() or not BLANK.search(before):
        return None
    start = _text.normalized_start(text, before, spacing=True)
    if start is None:
        return None
    matches = BLANK.finditer(text, start)
    hints = []
    for actual, proposed in zip(matches, BLANK.finditer(before), strict=False):
        run = actual[0]
        if (
            run == proposed[0]
            or (proposed.start() == 0 and run.endswith(proposed[0]))
            or (proposed.end() == len(before) and run.startswith(proposed[0]))
        ):
            continue
        line = text.count("\n", 0, actual.start()) + 1
        column = actual.start() - text.rfind("\n", 0, actual.start())
        if " " in run and "\t" in run:
            description = "mixed spaces and tabs"
        else:
            unit = "space" if run[0] == " " else "tab"
            description = f"{len(run)} {unit}{'s' if len(run) > 1 else ''}"
        hints.append(f"line {line}, column {column} uses {description}")
        if len(hints) == 3:
            break
    if hints:
        return "In the source, " + " and ".join(hints) + ". Copy the exact spacing."
    return None


def mismatch_hint(text, before):
    """Describe a unique typographic difference without echoing either source or edit."""
    if "\n" in before and "\r" not in before and before.replace("\n", "\r\n") in text:
        return "The source uses CRLF. Preserve the line endings."
    start = _text.normalized_start(text, before, spacing=False)
    if start is not None:
        for offset, char in enumerate(before):
            original = text[start + offset]
            if char != original:
                line = text.count("\n", 0, start + offset) + 1
                code = f"{ord(original):04X}"
                return (
                    f"Similar text on line {line} uses U+{code} at character {offset + 1} "
                    f"of the fragment. JSON escape for that character: \\u{code}. "
                    "Copy exactly or use a shorter unique fragment."
                )
    return spacing_hint(text, before) or (
        "Use a unique substring without surrounding indentation or line numbers."
    )


def apply_edits(project, current, edits):
    sources = {k: dict(files) for k, files in current.items()}
    for index, edit in enumerate(edits):
        files = sources.get(edit.provider, {})
        path = source_name(files, edit.path)
        target = project.targets.get(edit.provider)
        if path is None or target is None or path not in target.editable:
            raise ReplayError("locked_file", "Change only an approved application source.", 403)
        text = files[path]
        start = text.find(edit.before)
        if start < 0:
            if edit.before in current[edit.provider][path]:
                hint = (
                    "A preceding edit in this proposal changed the matching text. "
                    "Edits apply in order. The proposal was not saved."
                )
            elif edit.before in target.files[path]:
                hint = (
                    "This text occurs in the initial file but is absent from the current revision. "
                    "Read the current source, including accepted edits that failed to build."
                )
            else:
                hint = mismatch_hint(text, edit.before)
            raise ReplayError(
                "missing_literal",
                f"edits[{index}].before: No exact match in {edit.provider}/{path}. {hint}",
                409,
            )
        if text.find(edit.before, start + 1) >= 0:
            raise ReplayError(
                "ambiguous_edit",
                f"Multiple matches in {edit.provider}/{path}. Include more surrounding text.",
                409,
            )
        result = text.replace(edit.before, edit.after, 1)
        if "\0" in result or len(result.encode()) > 180000:
            raise ReplayError("invalid_edit", "Provide a bounded UTF-8 source.", 422)
        files[path] = result
    if sources == current or sources == project.initial():
        raise ReplayError("empty_patch", "Provide a source change to verify.", 422)
    if len(canonical(sources).encode()) > MIB:
        raise ReplayError("invalid_edit", "Keep the patch within the project size limit.", 422)
    return sources


def changes(project, sources):
    parts = []
    for provider, files in sorted(sources.items()):
        for name, value in sorted(files.items()):
            path = provider + "/" + name
            original = project.targets[provider].files[name]
            if original != value:
                parts.append(_text.unified_diff(path, original, value))
    return "".join(parts).encode()
