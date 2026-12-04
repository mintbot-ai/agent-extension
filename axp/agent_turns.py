"""AXP 0.6 agent turns: a standalone, stdlib-only host building block.

A notice (``axp.notifications``) is told to people and never reaches the
agent's model. Some extensions exist for the opposite: a text from a party
the agent's users chose to trust -- another agent of theirs, a device, a
service -- should wake the agent, which acts on it and answers. The
extension declares the SOURCES it hands such texts over from
(``provides.agent_turns``); at run time it hands the host one text at a
time over the host API and reads the agent's answer back (SPEC sections
4.2.5, 6.6).

The host decides how a turn runs. It may advertise models and projects as
opaque ids with titles, and for a model the reasoning efforts a turn on it
can be given; the extension offers them as a choice and names one when it
hands a text over, without knowing what any of them is.

This module may be byte-vendored without the rest of axp. No I/O.
"""
from __future__ import annotations

from copy import deepcopy
import re
from typing import Iterable, Mapping, NoReturn

NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
SOURCES_MAX = 8
SOURCE_TITLE_MAX = 60
SOURCE_SUMMARY_MAX = 400
THREAD_MAX = 120
FROM_MAX = 200
TEXT_MAX = 20000
INSTRUCTIONS_MAX = 2000
CHOICE_MAX = 200
MEMBERS = frozenset(("source", "thread", "from", "text", "instructions", "model", "effort", "project"))
_LANGUAGE_TAG = re.compile(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*")


class AgentTurnError(ValueError):
    """An invalid declaration or turn; the message identifies the field."""


def _fail(field: str, message: str) -> NoReturn:
    raise AgentTurnError(f"{field}: {message}")


def _plain(item: dict, field: str, prefix: str, limit: int, *, newlines: bool = False) -> str:
    value = item.get(field)
    if not isinstance(value, str) or not value.strip():
        _fail(prefix + field, "must be a non-empty string")
    if len(value) > limit:
        _fail(prefix + field, f"must be at most {limit} characters")
    if any((ord(char) < 32 and not (newlines and char in "\n\t")) or ord(char) == 127 for char in value):
        _fail(prefix + field, "must be plain text without control characters")
    return value


def validate_agent_turns(provides: dict) -> list[dict]:
    """Check a provides block and return detached copies of the sources it
    declares. Absent returns ``[]``; invalid input raises AgentTurnError.
    Unknown fields are retained, not interpreted."""
    if not isinstance(provides, dict):
        _fail("provides", "must be an object")
    if "agent_turns" not in provides:
        return []
    sources = provides["agent_turns"]
    if not isinstance(sources, list) or not all(isinstance(source, dict) for source in sources):
        _fail("provides.agent_turns", "must be a list of objects")
    if len(sources) > SOURCES_MAX:
        _fail("provides.agent_turns", f"must declare at most {SOURCES_MAX} sources")
    names: set[str] = set()
    for index, source in enumerate(sources):
        prefix = f"provides.agent_turns[{index}]."
        name = source.get("name")
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            _fail(prefix + "name", "must be a slug: lower-case letters, digits, '-' and '_', at most 64")
        if name in names:
            _fail(prefix + "name", f"{name!r} is declared twice")
        names.add(name)
        _plain(source, "title", prefix, SOURCE_TITLE_MAX)
        _plain(source, "summary", prefix, SOURCE_SUMMARY_MAX)
        localized = source.get("localized", {})
        if not isinstance(localized, dict):
            _fail(prefix + "localized", "must be an object keyed by language tag")
        for tag, texts in localized.items():
            if not isinstance(tag, str) or not _LANGUAGE_TAG.fullmatch(tag):
                _fail(prefix + "localized", f"{tag!r} is not a BCP 47 language tag")
            where = f"{prefix}localized.{tag}"
            if not isinstance(texts, dict) or not {"title", "summary"} & set(texts):
                _fail(where, "must be an object with a title and/or a summary")
            for field, limit in (("title", SOURCE_TITLE_MAX), ("summary", SOURCE_SUMMARY_MAX)):
                if field in texts:
                    _plain(texts, field, where + ".", limit)
    return deepcopy(sources)


def _choice(turn: dict, field: str, offered: Iterable[str], what: str) -> str | None:
    """An advertised id the turn names, or None when it names none."""
    if turn.get(field) is None:
        return None
    value = _plain(turn, field, "turn.", CHOICE_MAX)
    if value not in set(offered):
        _fail("turn." + field, f"names a {what} this host does not offer")
    return value


def _effort(turn: dict, model: str | None, efforts: Mapping[str, Iterable[str]] | None) -> str | None:
    """An effort the named model is advertised with, or None when the turn
    names none."""
    if turn.get("effort") is None:
        return None
    value = _plain(turn, "effort", "turn.", CHOICE_MAX)
    if model is None:
        _fail("turn.effort", "needs a model: an effort is advertised per model")
    if value not in set((efforts or {}).get(model) or ()):
        _fail("turn.effort", "names an effort this host does not offer for that model")
    return value


def validate_turn(turn: object, *, sources: Iterable[str], models: Iterable[str],
                  projects: Iterable[str], efforts: Mapping[str, Iterable[str]] | None = None) -> dict:
    """Check one text an extension hands the host for the agent and return it
    normalised: ``{source, thread, from, text, instructions, model, effort,
    project}``.

    *sources* are the names the installed manifest declares; *models* and
    *projects* the ids the host advertises now, and *efforts* for each such
    model id the effort ids it is advertised with (none: no model takes an
    effort). ``model``, ``effort`` and ``project`` absent (or null) leave the
    choice to the host; a named one must be advertised -- a host never
    guesses a substitute for a model or an effort that is gone. An effort is
    named only with a model.
    Members this function does not know are refused: what reaches the agent
    is two plain texts and who the first is from, nothing a host would have
    to interpret."""
    if not isinstance(turn, dict):
        _fail("turn", "must be an object")
    unknown = sorted(set(turn) - MEMBERS)
    if unknown:
        _fail("turn", f"has unknown members {unknown}")
    source = turn.get("source")
    if not isinstance(source, str) or source not in set(sources):
        _fail("turn.source", "must name a source the installed manifest declares in provides.agent_turns")
    instructions = ""
    if turn.get("instructions") not in (None, ""):
        instructions = _plain(turn, "instructions", "turn.", INSTRUCTIONS_MAX, newlines=True)
    model = _choice(turn, "model", models, "model")
    return {
        "source": source,
        "thread": _plain(turn, "thread", "turn.", THREAD_MAX),
        "from": _plain(turn, "from", "turn.", FROM_MAX),
        "text": _plain(turn, "text", "turn.", TEXT_MAX, newlines=True),
        "instructions": instructions,
        "model": model,
        "effort": _effort(turn, model, efforts),
        "project": _choice(turn, "project", projects, "project"),
    }
