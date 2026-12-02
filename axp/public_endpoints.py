"""AXP 0.6 public endpoints: a standalone, stdlib-only host building block.

An extension may ask the host to publish a few exact routes of one of its
loopback services on the host's own HTTPS origin, WITHOUT a credential: a
webhook receiver, a public key document, an inbox other parties post to.
The host shows the routes for consent, relays nothing else, and the owner
can withdraw the publication at any time (SPEC section 4.2.3). This module
may be byte-vendored without the rest of axp. Validation performs no I/O.
"""
from __future__ import annotations

from copy import deepcopy
import re
from typing import NoReturn
from urllib.parse import urlsplit

NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
SUMMARY_MAX = 400
ROUTES_MAX = 16
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
DEFAULT_MAX_BODY_BYTES = 65536
MAX_BODY_BYTES_LIMIT = 16 * 1024 * 1024
LOOPBACK_HOSTS = frozenset(("127.0.0.1", "localhost", "::1"))
_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")


class PublicEndpointError(ValueError):
    """An invalid public endpoint; the message identifies its manifest field."""


def _fail(field: str, message: str) -> NoReturn:
    raise PublicEndpointError(f"{field}: {message}")


def _plain(item: dict, field: str, prefix: str, limit: int) -> None:
    value = item.get(field)
    if not isinstance(value, str) or not value.strip():
        _fail(prefix + field, "must be a non-empty string")
    if len(value) > limit:
        _fail(prefix + field, f"must be at most {limit} characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        _fail(prefix + field, "must be plain text without control characters")


def valid_path(path: object) -> bool:
    """An exact route path: ``/`` or ``/seg/seg``, unreserved characters
    only, no empty, ``.`` or ``..`` segment, no query, no trailing slash."""
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 256:
        return False
    if path == "/":
        return True
    return all(_SEGMENT.fullmatch(part) and part not in (".", "..") for part in path[1:].split("/"))


def loopback_http(endpoint: object) -> bool:
    """True for ``http://<loopback>:<port>[/base]``: the only kind of service
    endpoint a host may relay public routes to."""
    if not isinstance(endpoint, str):
        return False
    try:
        target = urlsplit(endpoint)
        port = target.port
    except ValueError:
        return False
    return (target.scheme == "http" and target.hostname in LOOPBACK_HOSTS and bool(port)
            and not target.username and not target.query and not target.fragment)


def _check_route(route: object, where: str) -> None:
    if not isinstance(route, dict):
        _fail(where, "must be an object {path, methods}")
    if not valid_path(route.get("path")):
        _fail(where + ".path", "must be an exact path such as /inbox: unreserved characters, "
                               "no '.' or '..' segment, no query, no trailing slash")
    methods = route.get("methods")
    if (not isinstance(methods, list) or not methods or len(set(methods)) != len(methods)
            or not all(method in METHODS for method in methods)):
        _fail(where + ".methods", f"must be a non-empty list drawn from {list(METHODS)}, each once")
    if "max_body_bytes" in route:
        limit = route["max_body_bytes"]
        if not isinstance(limit, int) or isinstance(limit, bool) or not 0 <= limit <= MAX_BODY_BYTES_LIMIT:
            _fail(where + ".max_body_bytes", f"must be an integer from 0 to {MAX_BODY_BYTES_LIMIT}")


def validate_public_endpoints(provides: dict) -> list[dict]:
    """Check a provides block and return detached copies of its public
    endpoints. Absent returns ``[]``; invalid input raises
    PublicEndpointError. Unknown fields are retained, not interpreted."""
    if not isinstance(provides, dict):
        _fail("provides", "must be an object")
    if "public_endpoints" not in provides:
        return []
    entries = provides["public_endpoints"]
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        _fail("provides.public_endpoints", "must be a list of objects")
    services = provides.get("services", [])
    by_name = ({service.get("name"): service for service in services if isinstance(service, dict)}
               if isinstance(services, list) else {})
    names: set[str] = set()
    for index, entry in enumerate(entries):
        prefix = f"provides.public_endpoints[{index}]."
        name = entry.get("name")
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            _fail(prefix + "name", "must be a slug: lower-case letters, digits, '-' and '_', at most 64")
        if name in names:
            _fail(prefix + "name", f"{name!r} is declared twice")
        names.add(name)
        _plain(entry, "summary", prefix, SUMMARY_MAX)
        service = by_name.get(entry.get("service"))
        if service is None:
            _fail(prefix + "service", "must name a provides.services entry")
        if not loopback_http(service.get("endpoint")):
            _fail(prefix + "service", "must name a service whose endpoint is http://<loopback>:<port>")
        routes = entry.get("routes")
        if not isinstance(routes, list) or not 1 <= len(routes) <= ROUTES_MAX:
            _fail(prefix + "routes", f"must list 1 to {ROUTES_MAX} routes")
        seen: set[str] = set()
        for at, route in enumerate(routes):
            _check_route(route, f"{prefix}routes[{at}]")
            if route["path"] in seen:
                _fail(f"{prefix}routes[{at}].path", f"{route['path']!r} is listed twice")
            seen.add(route["path"])
    return deepcopy(entries)


def match_route(entry: dict, method: str, path: str) -> dict | None:
    """The route of a validated *entry* that takes *method* on exactly
    *path*, or None: what a host asks before it relays anything."""
    for route in entry.get("routes") or []:
        if route.get("path") == path and method in (route.get("methods") or []):
            return route
    return None


def body_limit(route: dict) -> int:
    """How many request-body bytes a host lets through on *route*."""
    limit = route.get("max_body_bytes", DEFAULT_MAX_BODY_BYTES)
    return limit if isinstance(limit, int) and not isinstance(limit, bool) else DEFAULT_MAX_BODY_BYTES
