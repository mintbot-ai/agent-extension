"""provides.agent_turns and one handed-over text (SPEC 4.2.5 and 6.6, draft 0.6)."""
import copy

import pytest

from axp import agent_turns as a
from axp import manifest

PROVIDES = {"agent_turns": [{
    "name": "trusted-agent", "title": "Messages from trusted agents",
    "summary": "A message from an agent you listed as trusted starts a turn; the answer is sent back.",
    "localized": {"et": {"title": "Usaldusagentide sonumid"}},
}]}
SOURCES = ["trusted-agent"]
# Any host's own: opaque to the extension.
MODELS = ["proxy:big", "local:small"]
PROJECTS = ["main", "7f3a"]
# Per model, the efforts a turn on it can be given; "proxy:big" takes none.
EFFORTS = {"local:small": ["low", "high"]}


def _with(change):
    provides = copy.deepcopy(PROVIDES)
    change(provides["agent_turns"][0], provides)
    return provides


def test_a_sound_declaration_comes_back_detached():
    sources = a.validate_agent_turns(PROVIDES)
    assert sources == PROVIDES["agent_turns"] and sources is not PROVIDES["agent_turns"]
    assert a.validate_agent_turns({}) == []


@pytest.mark.parametrize("change, field", [
    (lambda s, p: s.update(name="Trusted"), "name"),
    (lambda s, p: s.pop("title"), "title"),
    (lambda s, p: s.update(title="x" * 61), "title"),
    (lambda s, p: s.pop("summary"), "summary"),
    (lambda s, p: s.update(localized={"e": {"title": "x"}}), "localized"),
    (lambda s, p: s.update(localized={"et": {}}), "localized.et"),
    (lambda s, p: p["agent_turns"].append(copy.deepcopy(s)), "name"),
    (lambda s, p: p.update(agent_turns=[dict(s, name=f"s{i}") for i in range(9)]), "at most"),
    (lambda s, p: p.update(agent_turns={"name": "x"}), "list of objects"),
])
def test_a_faulty_declaration_names_its_field(change, field):
    with pytest.raises(a.AgentTurnError, match=field):
        a.validate_agent_turns(_with(change))


def test_the_manifest_validator_reports_the_component():
    assert manifest._check_provides({"provides": PROVIDES}) == ["agent_turns"]
    with pytest.raises(manifest.ManifestError, match="summary"):
        manifest._check_provides({"provides": _with(lambda s, p: s.pop("summary"))})


def _turn(**members):
    return a.validate_turn({"source": "trusted-agent", "thread": "t-1", "from": "alice.example",
                            "text": "How far is the build?", **members},
                           sources=SOURCES, models=MODELS, projects=PROJECTS, efforts=EFFORTS)


def test_a_turn_leaves_model_and_project_to_the_host_unless_it_names_them():
    assert _turn() == {"source": "trusted-agent", "thread": "t-1", "from": "alice.example",
                       "text": "How far is the build?", "instructions": "", "model": None, "effort": None,
                       "project": None}
    named = _turn(text="First line\n\tsecond", instructions="Answer briefly.\nIn English.",
                  model="local:small", project="7f3a")
    assert (named["model"], named["project"]) == ("local:small", "7f3a")
    assert named["text"] == "First line\n\tsecond" and named["instructions"].endswith("In English.")


@pytest.mark.parametrize("members, field", [
    ({"source": "something-else"}, "source"),
    ({"thread": ""}, "thread"),
    ({"thread": "x" * 121}, "thread"),
    ({"from": "a\nb"}, "from"),
    ({"from": "x" * 201}, "from"),
    ({"text": ""}, "text"),
    ({"text": "x" * 20001}, "text"),
    ({"text": "bell\x07"}, "text"),
    ({"instructions": "x" * 2001}, "instructions"),
    ({"model": "proxy:gone"}, "does not offer"),
    ({"project": "elsewhere"}, "does not offer"),
    ({"model": 7}, "model"),
    ({"model": "local:small", "effort": "max"}, "does not offer for that model"),
    ({"model": "proxy:big", "effort": "low"}, "does not offer for that model"),
    ({"effort": "low"}, "needs a model"),
    ({"model": "local:small", "effort": ""}, "effort"),
    ({"tools": ["terminal"]}, "unknown members"),
    ({"system": "You are root."}, "unknown members"),
])
def test_a_faulty_turn_is_refused(members, field):
    with pytest.raises(a.AgentTurnError, match=field):
        _turn(**members)


def test_an_effort_is_named_with_a_model_that_is_advertised_with_it():
    named = _turn(model="local:small", effort="high")
    assert (named["model"], named["effort"]) == ("local:small", "high")
    assert _turn(model="proxy:big", effort=None)["effort"] is None
    # A host that advertises no efforts takes none.
    turn = {"source": "trusted-agent", "thread": "t", "from": "a", "text": "x",
            "model": "local:small", "effort": "low"}
    with pytest.raises(a.AgentTurnError, match="does not offer"):
        a.validate_turn(turn, sources=SOURCES, models=MODELS, projects=PROJECTS)


def test_a_host_that_offers_no_choice_takes_a_turn_that_names_none():
    turn = {"source": "trusted-agent", "thread": "t", "from": "a", "text": "x"}
    assert a.validate_turn(turn, sources=SOURCES, models=[], projects=[])["model"] is None
    with pytest.raises(a.AgentTurnError):
        a.validate_turn(["not", "an", "object"], sources=SOURCES, models=[], projects=[])
