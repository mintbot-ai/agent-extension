"""provides.notifications and one notice (SPEC 4.2.4 and 6.6, draft 0.6)."""
import copy

import pytest

from axp import notifications as n

PROVIDES = {"notifications": [{
    "name": "message-received", "title": "A message from another agent",
    "summary": "Sent when another agent's sealed message was accepted.",
    "localized": {"et": {"title": "Sonum teiselt agendilt"}},
}]}
KINDS = ["message-received"]
# Any host's own: this one happens to have a messenger and a pager.
CHANNELS = ["signal", "whatsapp", "pager.duty"]


def _with(change):
    provides = copy.deepcopy(PROVIDES)
    change(provides["notifications"][0], provides)
    return provides


def test_a_sound_declaration_comes_back_detached():
    kinds = n.validate_notifications(PROVIDES)
    assert kinds == PROVIDES["notifications"] and kinds is not PROVIDES["notifications"]
    assert n.validate_notifications({}) == []


@pytest.mark.parametrize("change, field", [
    (lambda k, p: k.update(name="Message"), "name"),
    (lambda k, p: k.pop("title"), "title"),
    (lambda k, p: k.update(title="x" * 61), "title"),
    (lambda k, p: k.pop("summary"), "summary"),
    (lambda k, p: k.update(localized={"e": {"title": "x"}}), "localized"),
    (lambda k, p: k.update(localized={"et": {}}), "localized.et"),
    (lambda k, p: p["notifications"].append(copy.deepcopy(k)), "name"),
    (lambda k, p: p.update(notifications=[dict(k, name=f"k{i}") for i in range(17)]), "at most"),
])
def test_a_faulty_declaration_names_its_field(change, field):
    with pytest.raises(n.NotificationError, match=field):
        n.validate_notifications(_with(change))


def _notice(**members):
    return n.validate_notice({"kind": "message-received", "title": "alice.example wrote", **members},
                             kinds=KINDS, channels=CHANNELS)


def test_a_notice_names_no_channel_unless_it_narrows_them():
    assert _notice() == {"kind": "message-received", "title": "alice.example wrote", "body": "",
                         "channels": None, "dedupe_key": None}
    narrowed = _notice(body="First line\nsecond", channels=["whatsapp", "signal"], dedupe_key="m-1")
    # In the host's own order, whatever order the extension wrote them in.
    assert narrowed["channels"] == ["signal", "whatsapp"] and narrowed["body"] == "First line\nsecond"
    assert _notice(channels=[])["channels"] == []


@pytest.mark.parametrize("members, field", [
    ({"kind": "something-else"}, "kind"),
    ({"title": ""}, "title"),
    ({"title": "x" * 121}, "title"),
    ({"title": "a\nb"}, "title"),
    ({"body": "x" * 1001}, "body"),
    ({"body": "bell\x07"}, "body"),
    ({"channels": ["telegram"]}, "does not offer"),
    ({"channels": "signal"}, "channels"),
    ({"channels": ["signal", "signal"]}, "channels"),
    ({"url": "https://example.com"}, "unknown members"),
    ({"html": "<b>x</b>"}, "unknown members"),
    ({"dedupe_key": ""}, "dedupe_key"),
])
def test_a_faulty_notice_is_refused(members, field):
    with pytest.raises(n.NotificationError, match=field):
        _notice(**members)


def test_a_host_without_channels_takes_a_notice_that_names_none():
    assert n.validate_notice({"kind": "message-received", "title": "x"}, kinds=KINDS, channels=[])["channels"] is None
    with pytest.raises(n.NotificationError):
        n.validate_notice(["not", "an", "object"], kinds=KINDS, channels=[])
