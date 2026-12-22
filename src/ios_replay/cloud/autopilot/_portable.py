"""Autopilot text operations for the portable Python wheel and offline kits."""

import difflib
import io
import itertools
import re

# Each character maps to a single character, so offsets stay in the original text.
TYPOGRAPHY = str.maketrans("\u2018\u2019\u201c\u201d\u00a0\u202f\u2009", "''\"\"   ")
BLANK = re.compile(r"[ \t]+")


def normalized_start(text: str, fragment: str, spacing: bool) -> int | None:
    if spacing:
        normalized = BLANK.sub(" ", text)
        needle = BLANK.sub(" ", fragment)
    else:
        normalized = text.translate(TYPOGRAPHY)
        needle = fragment.translate(TYPOGRAPHY)
    start = normalized.find(needle)
    if not needle or start < 0 or normalized.find(needle, start + 1) >= 0:
        return None
    if not spacing or (last := normalized.rfind(" ", 0, start)) < 0:
        return start
    # The gap from the preceding whitespace run to the match is unchanged.
    skip = normalized.count(" ", 0, last)
    previous = next(itertools.islice(BLANK.finditer(text), skip, None))
    return previous.end() + (start - last - 1)


def source_lines(text):
    """Split only at LF, keeping every character needed for a literal edit or Git patch."""
    return io.StringIO(text, newline="\n").readlines()


def unified_diff(path: str, old: str, new: str) -> str:
    parts = []
    for line in difflib.unified_diff(
        source_lines(old), source_lines(new), "a/" + path, "b/" + path
    ):
        parts.append(line)
        if not line.endswith("\n"):
            parts.append("\n\\ No newline at end of file\n")
    return "".join(parts)
