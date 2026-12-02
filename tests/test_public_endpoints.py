"""provides.public_endpoints (SPEC 4.2.3, draft 0.6)."""
import copy

import pytest

from axp import public_endpoints as pe

PROVIDES = {
    "services": [{"name": "inbox", "kind": "daemon", "endpoint": "http://127.0.0.1:8671"}],
    "public_endpoints": [{
        "name": "didcomm", "service": "inbox", "summary": "Other agents fetch the keys and post sealed messages.",
        "routes": [{"path": "/did.json", "methods": ["GET", "HEAD"]},
                   {"path": "/didcomm", "methods": ["POST"], "max_body_bytes": 262144}],
    }],
}


def _with(change):
    provides = copy.deepcopy(PROVIDES)
    change(provides["public_endpoints"][0], provides)
    return provides


def test_a_sound_declaration_comes_back_detached():
    entries = pe.validate_public_endpoints(PROVIDES)
    assert entries == PROVIDES["public_endpoints"] and entries is not PROVIDES["public_endpoints"]
    assert pe.validate_public_endpoints({"services": []}) == []


@pytest.mark.parametrize("change, field", [
    (lambda e, p: e.update(name="Did"), "name"),
    (lambda e, p: e.pop("summary"), "summary"),
    (lambda e, p: e.update(summary="a\nb"), "summary"),
    (lambda e, p: e.update(service="nobody"), "service"),
    (lambda e, p: p["services"][0].update(endpoint="http://0.0.0.0:8671"), "service"),
    (lambda e, p: p["services"][0].update(endpoint="https://example.com"), "service"),
    (lambda e, p: p["services"][0].update(endpoint="tcp://127.0.0.1:6379"), "service"),
    (lambda e, p: p["services"][0].pop("endpoint"), "service"),
    (lambda e, p: e.update(routes=[]), "routes"),
    (lambda e, p: e.update(routes=[{"path": "/a", "methods": ["GET"]}] * 17), "routes"),
    (lambda e, p: e["routes"][0].update(path="did.json"), "path"),
    (lambda e, p: e["routes"][0].update(path="/a/../b"), "path"),
    (lambda e, p: e["routes"][0].update(path="/a/"), "path"),
    (lambda e, p: e["routes"][0].update(path="/a?x=1"), "path"),
    (lambda e, p: e["routes"][0].update(path="/a/*"), "path"),
    (lambda e, p: e["routes"][1].update(path="/did.json"), "path"),
    (lambda e, p: e["routes"][0].update(methods=[]), "methods"),
    (lambda e, p: e["routes"][0].update(methods=["GET", "GET"]), "methods"),
    (lambda e, p: e["routes"][0].update(methods=["OPTIONS"]), "methods"),
    (lambda e, p: e["routes"][0].update(methods="GET"), "methods"),
    (lambda e, p: e["routes"][1].update(max_body_bytes=-1), "max_body_bytes"),
    (lambda e, p: e["routes"][1].update(max_body_bytes=True), "max_body_bytes"),
    (lambda e, p: e["routes"][1].update(max_body_bytes=pe.MAX_BODY_BYTES_LIMIT + 1), "max_body_bytes"),
    (lambda e, p: p["public_endpoints"].append(copy.deepcopy(e)), "name"),
])
def test_a_faulty_declaration_names_its_field(change, field):
    with pytest.raises(pe.PublicEndpointError, match=field):
        pe.validate_public_endpoints(_with(change))


def test_only_a_declared_method_on_an_exact_path_matches():
    (entry,) = pe.validate_public_endpoints(PROVIDES)
    assert pe.match_route(entry, "GET", "/did.json")["path"] == "/did.json"
    assert pe.body_limit(pe.match_route(entry, "POST", "/didcomm")) == 262144
    assert pe.body_limit(pe.match_route(entry, "GET", "/did.json")) == pe.DEFAULT_MAX_BODY_BYTES
    for method, path in (("POST", "/did.json"), ("GET", "/didcomm"), ("GET", "/did.json/x"), ("GET", "/"),
                         ("GET", "/DID.JSON"), ("GET", "/did.json/")):
        assert pe.match_route(entry, method, path) is None


def test_the_manifest_validator_checks_them():
    from axp import manifest

    assert manifest.validate_public_endpoints(PROVIDES)
    with pytest.raises(manifest.ManifestError, match="routes"):
        manifest.validate_public_endpoints(_with(lambda e, p: e.update(routes=[])))
