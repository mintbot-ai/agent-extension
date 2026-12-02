"""AXP 0.6 notifications: a standalone, stdlib-only host building block.

An extension may tell the people who use the agent that something happened:
a message arrived, a job finished, a limit was reached. It declares the
KINDS of notice it sends (``provides.notifications``); at run time it hands
the host one notice at a time over the host API (SPEC sections 4.2.4, 6.6).

Where a notice goes is the host's business, not the protocol's. A host
advertises its own delivery channels as opaque ids with titles -- a web
panel and Telegram on one host, Signal and WhatsApp on another, a desktop
toast on a third -- and the extension never needs to know what any of them
is. It may offer the advertised channels as a choice and name a subset when
it sends; a name the host did not advertise is refused, never guessed.

This module may be byte-vendored without the rest of axp. No I/O.
"""
from __future__ import annotations

from copy import deepcopy
import re
from typing import Iterable, NoReturn

NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
CHANNEL_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
KINDS_MAX = 16
KIND_TITLE_MAX = 60
KIND_SUMMARY_MAX = 400
TITLE_MAX = 120
BODY_MAX = 1000
DEDUPE_KEY_MAX = 120
CHANNELS_MAX = 16
_LANGUAGE_TAG = re.compile(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*")


class NotificationError(ValueError):
    """An invalid declaration or notice; the message identifies the field."""


def _fail(field: str, message: str) -> NoReturn:
    raise NotificationError(f"{field}: {message}")


def _plain(item: dict, field: str, prefix: str, limit: int, *, newlines: bool = False) -> str:
    value = item.get(field)
    if not isinstance(value, str) or not value.strip():
        _fail(prefix + field, "must be a non-empty string")
    if len(value) > limit:
        _fail(prefix + field, f"must be at most {limit} characters")
    if any((ord(char) < 32 and not (newlines and char == "\n")) or ord(char) == 127 for char in value):
        _fail(prefix + field, "must be plain text without control characters")
    return value


def validate_notifications(provides: dict) -> list[dict]:
    """Check a provides block and return detached copies of the notice kinds
    it declares. Absent returns ``[]``; invalid input raises
    NotificationError. Unknown fields are retained, not interpreted."""
    if not isinstance(provides, dict):
        _fail("provides", "must be an object")
    if "notifications" not in provides:
        return []
    kinds = provides["notifications"]
    if not isinstance(kinds, list) or not all(isinstance(kind, dict) for kind in kinds):
        _fail("provides.notifications", "must be a list of objects")
    if len(kinds) > KINDS_MAX:
        _fail("provides.notifications", f"must declare at most {KINDS_MAX} kinds")
    names: set[str] = set()
    for index, kind in enumerate(kinds):
        prefix = f"provides.notifications[{index}]."
        name = kind.get("name")
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            _fail(prefix + "name", "must be a slug: lower-case letters, digits, '-' and '_', at most 64")
        if name in names:
            _fail(prefix + "name", f"{name!r} is declared twice")
        names.add(name)
        _plain(kind, "title", prefix, KIND_TITLE_MAX)
        _plain(kind, "summary", prefix, KIND_SUMMARY_MAX)
        localized = kind.get("localized", {})
        if not isinstance(localized, dict):
            _fail(prefix + "localized", "must be an object keyed by language tag")
        for tag, texts in localized.items():
            if not isinstance(tag, str) or not _LANGUAGE_TAG.fullmatch(tag):
                _fail(prefix + "localized", f"{tag!r} is not a BCP 47 language tag")
            where = f"{prefix}localized.{tag}"
            if not isinstance(texts, dict) or not {"title", "summary"} & set(texts):
                _fail(where, "must be an object with a title and/or a summary")
            for field, limit in (("title", KIND_TITLE_MAX), ("summary", KIND_SUMMARY_MAX)):
                if field in texts:
                    _plain(texts, field, where + ".", limit)
    return deepcopy(kinds)


def validate_notice(notice: object, *, kinds: Iterable[str], channels: Iterable[str]) -> dict:
    """Check one notice an extension hands the host and return it normalised:
    ``{kind, title, body, channels, dedupe_key}``.

    *kinds* are the names the installed manifest declares, *channels* the ids
    the host advertises now. ``channels`` absent (or null) means every channel
    the people chose on the host; a list narrows it and must name advertised
    channels only. Members this function does not know are refused: a notice
    is small on purpose, and a host must never guess at a link, a button or
    markup it was not designed to draw."""
    if not isinstance(notice, dict):
        _fail("notice", "must be an object")
    unknown = sorted(set(notice) - {"kind", "title", "body", "channels", "dedupe_key"})
    if unknown:
        _fail("notice", f"has unknown members {unknown}")
    kind = notice.get("kind")
    if not isinstance(kind, str) or kind not in set(kinds):
        _fail("notice.kind", "must name a kind the installed manifest declares in provides.notifications")
    title = _plain(notice, "title", "notice.", TITLE_MAX)
    body = ""
    if notice.get("body") not in (None, ""):
        body = _plain(notice, "body", "notice.", BODY_MAX, newlines=True)
    advertised = list(channels)
    wanted = notice.get("channels")
    if wanted is None:
        chosen = None
    else:
        if (not isinstance(wanted, list) or len(wanted) > CHANNELS_MAX or len(set(map(str, wanted))) != len(wanted)
                or not all(isinstance(channel, str) and CHANNEL_RE.fullmatch(channel) for channel in wanted)):
            _fail("notice.channels", "must be a list of channel ids, each once")
        missing = sorted(set(wanted) - set(advertised))
        if missing:
            _fail("notice.channels", f"names channels this host does not offer: {missing}")
        chosen = [channel for channel in advertised if channel in wanted]
    dedupe_key = notice.get("dedupe_key")
    if dedupe_key is not None:
        dedupe_key = _plain(notice, "dedupe_key", "notice.", DEDUPE_KEY_MAX)
    return {"kind": kind, "title": title, "body": body, "channels": chosen, "dedupe_key": dedupe_key}
