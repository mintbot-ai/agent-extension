# Changelog

## unreleased — draft 0.5

- Draft 0.6: add optional `provides.public_endpoints` (exact routes of a
  loopback service the host publishes to anyone, without a credential),
  `provides.notifications` (kinds of notice an extension sends to the agent's
  users; the host advertises its own delivery channels and the protocol names
  none) and the optional host API (`AXP_HOST_API`, `AXP_HOST_API_TOKEN_FILE`;
  `GET /v1/host`, `POST /v1/notifications`). Standalone, vendorable validators
  `axp.public_endpoints` and `axp.notifications`. Additive: 0.5 hosts ignore
  all three; version constants unchanged while the draft settles.
- Draft 0.6 host API: optional `notifications.choice` (`"host"` when the
  users choose on the host where an extension's notices go: the extension
  then offers no choice of its own and names no channels); `skipped` is
  reported for every channel a notice was for that the users kept back; a
  notice whose every delivery failed may be handed over again under the same
  `dedupe_key`.
- Draft 0.6: add optional `provides.agent_turns` (the sources whose texts an
  extension hands to the agent as a turn -- a party the users named as
  trusted and the extension authenticated) with host API routes
  `POST /v1/agent-turns` and `GET /v1/agent-turns/{turn}`; the host frames
  the text, marks the conversation, returns the agent's answer and may
  advertise models and projects as opaque ids. Standalone, vendorable
  validator `axp.agent_turns`. Additive: hosts without it ignore it.
- Draft 0.6 agent turns: a model the host advertises may carry `efforts`
  (opaque `{id, title}`, weakest first) and a turn may name one with its
  model as `effort`; a host refuses an effort it does not advertise for that
  model (`400 unknown_effort`). `axp.agent_turns.validate_turn` takes
  `efforts=` and returns `effort`. Additive: an extension names an effort
  only where the host advertises one.
- Add opt-in `axp init --template skill|cli|mcp|service`: runnable minimal POSIX
  projects, explicit local package allowlists and `axp.toml`; manifest-only init
  remains unchanged. Preflight scaffold collisions; refuse symlink destinations.
- Add offline `axp check`: separate structural validity, draft and local static
  publish readiness; inspect declared files, tar.gz/ZIP contents and hashes,
  placeholders, runtime declarations and signatures without executing package
  code or making network requests. Stable code/field/message/remedy diagnostics;
  optional compact/JSON reports for check and validate, preserving validate defaults.
- Add deterministic local `axp pack`, conservative path/secret/archive guards,
  and project artifact/signing-key PATH defaults with CLI overrides. Reuse the
  existing release pipeline; derive only an absent signing public key, never
  replace a mismatched declaration. Guard release output collisions and key/artifact
  clobbers. No implicit build, install, upload or publication. Document the local
  workflow and add CLI smoke coverage for all templates through pack/release/check.
  Python 3.10 uses conditional `tomli`; no protocol schema changes.

- Fail closed on malformed key-directory extension scopes and roles, including
  explicit null and mixed valid/invalid arrays. Preserve absent-field defaults
  and schema-compatible future role strings. Add schema parity and raw-directory
  conformance cases; clarify the limits of roles on pre-role hosts.
- Resolve CLI entitlement grace as explicit `--grace-days` > manifest
  `commerce.grace_days` > 7 for both verify and inspect; reject negative CLI
  overrides and explicit null manifest grace. Conformance now exercises zero
  and extended manifest grace; the public commerce-summary API is unchanged.


- Commerce (SPEC 14, `docs/COMMERCE.md`): an extension may be sold without
  AXP touching payment. The optional `commerce` block declares whether an
  *entitlement* is `required` or `optional`, the plans for sale (one-time,
  subscription, trial; a one-time plan with `updates_months` is the
  perpetual-licence-plus-update-window model), a `checkout_url`, an issuer
  `refresh_url` and the `issuers` whose keys may sign. The entitlement is a
  small JCS + ed25519 document bound to the host's own key (`holder`) with
  two dates, `valid_until` and `updates_until`; the key directory gains
  `roles` so the online issuing key is listed with `["entitlement"]` and can
  never move a manifest pin (an entry without `roles` means manifest only,
  unchanged). `targets[].delivery.auth: {scheme: entitlement}` gates the
  artifact: the manifest stays public, the bytes are released only against
  an `Authorization: AXP-Entitlement <token>` header carrying a short-lived,
  audience-bound *presentation* signed by the host key — the same header a
  host POSTs to `refresh_url` to obtain or renew an entitlement. Hosts hand
  hooks a stable `AXP_ENTITLEMENT_FILE`, disable (never uninstall) after a
  grace window, and withhold releases published after `updates_until`.
  Reference: `axp.entitlements` (issue / verify / time status /
  `covers_release` / presentations / `EntitlementStore`),
  `parse_key_directory(role=…)`, `validate()` reports `commerce`, the CLI
  gains `axp entitlement issue | verify | present | inspect` and `axp keydir
  --entitlement-key`, `schema/agent-extension-entitlement.schema.json`, the
  signed `examples/paid-tool/` fixture (manifest, key directory with both
  roles, entitlement, public example keys) and `conformance/test_commerce.py`
  behind the optional `verify_entitlement` adapter method. Open questions
  moved to SPEC 15.
- `commerce.payment` (SPEC 14.5): the machine-payable rails an issuer's
  refresh `402` speaks, `x402` named. A host with an x402 client MAY settle
  the `402` and repeat the POST with the payment header beside its
  presentation, receiving an ordinary entitlement bound to that holder; a
  host without one treats the `402` as before. Open vocabulary, nothing
  required of hosts or issuers, import and checkout keep working. Plan
  prices accept a stablecoin ticker (`USDC`) besides ISO 4217.
- Endpoint access gains *Direct access*, a host option: the owner may publish
  one bearer-authenticated endpoint on the host's own HTTPS origin so a client
  reaches it without a tunnel. Off by default, an explicit per-endpoint owner
  choice beside a plain warning, the endpoint's own token checked in constant
  time before anything reaches the extension, no host credential forwarded,
  fail closed on a missing token or a disabled extension. No manifest field
  controls it; the extension keeps listening on loopback.
- Settings sections: management and use are different places. A host's
  extension list manages (switch, update policy, update, remove) and links to
  the extension's section; views and connection settings live in the section.
  An extension with neither a section nor views gets no "open" link.
- `permissions.network_egress` accepts `*` and `*:port`: egress to any host
  (on that port), the open internet, for extensions that are a browser or a
  workstation. Consent shows it as the widest grant; the ratchet treats a
  change to it as widening (`*` covers every host in `permissions_widened`).
  A host that filters egress by name cannot narrow a port-less `*`: it leaves
  the network half off for that extension and records it, instead of running
  a proxy that admits everything and calling it containment.
- Correct the forward-compatibility promise: lifecycle keys are a closed
  vocabulary, including namespaced keys. Pre-0.5 reference validators/schemas
  reject activation hooks; declaring them requires a 0.5 host upgrade, not
  just the panel helper. Add a compatibility regression without changing
  validation behavior.
- Clarify panel subtree derivation: a non-trailing-slash entry uses its parent
  directory, so `/desktop` grants `/`, unlike `/desktop/`.

- Add optional `provides.panel_views`: unique safe names, title/icon hints,
  service references, strict literal-loopback HTTP origins, unencoded safe
  entry paths and forward-compatible string capabilities (`pin`, `fullscreen`).
  Export `axp.validate_panel_views(provides) -> list[dict]` and `PanelViewError`
  from a standalone stdlib-only `axp/panel_views.py` module for byte-vendoring;
  integrate it into whole-manifest `validate`.
- Specify host-owned HTTP/WebSocket prefix proxying and isolated browser views:
  short-lived principal/extension/view-scoped capabilities, no owner/member
  credentials in frame URLs or upstream requests, scoped null-origin handling,
  no-store/no-referrer, and socket-closing revocation on disable/uninstall/expiry.
  The reference library validates declarations; actual proxy enforcement stays
  in each host and has a separate integration acceptance checklist.
- Add optional runtime-neutral lifecycle `enable`/`disable` hooks. Secure
  disable revokes access before stopping services or invoking extension code;
  failed hooks never restore access. Unsupported hosts must not expose views.
- Bump package, publisher skeleton, schemas and current spec to 0.5. Add an
  unsigned illustrative panel-view fixture and declaration conformance tests;
  preserve the existing signed sample-memory fixture byte-for-byte.


- `axp resolve <repository-url>` and `axp.repository`: the SPEC 3.1
  repository walk as reusable, fetch-injected code (latest release → release
  listing, pre-releases included → repository root; only an absent document
  moves on; `…/tree/<ref>` and `…/releases/tag/<tag>` pin) plus the 7.1
  `github` listing resolver. The command shows a publisher which document
  hosts will install — source, signature, key listed in the publisher key
  directory — and, with `--installed`/`--tracked`, what the update source
  would offer. SPEC 3.1 step 3 now spells out that order. Hosts plug in
  their own `fetch` and, if they validate or flatten manifests themselves,
  `parse`; `NoManifest` (nothing published — the only outcome a host may
  answer with an unmanaged install) and `Unsigned` are typed so a host maps
  them to its own result codes.

- Endpoint access (SPEC 4.2 "Endpoint access", schema `$defs.endpointAuth`,
  `axp.manifest`, HOST-GUIDE, hermes profile): an `http`/`sse` entry in
  `provides.mcp_servers` and a `provides.services` entry with an `endpoint`
  may declare `auth: {scheme: bearer, token_file: state:<path>}` — how a
  client authenticates there. The token file lives below the extension's own
  state scope and is created by the extension (typically in `install`), never
  shipped. A host that understands it fills the header into its runtime's MCP
  registration and may show the owner, on an authenticated surface only, how
  to connect an external client; unknown schemes are ignored (2.4). Additive
  and backward compatible: `auth` on a `stdio` server or on a service without
  an `endpoint` is refused, everything else is unchanged.

- Runtime containment (SPEC 4.4 / 5.3 / 11, HOST-GUIDE "Runtime
  containment", hermes + posix profiles, README): the Sandboxed profile now
  covers the components a host launches itself — `services` bound with
  `command` (host-owned unit) or `unit` (drop-in), and stdio `mcp_servers`
  registered as `systemd-run --pipe` wrappers — reported `enforced` per
  component, with a per-extension egress proxy address and a containment
  ladder (full → filesystem only → network only → bare) so a component that
  refuses full containment keeps what it can before dropping to `declared`. In-process
  plugin code still caps at `advisory`. `component_map.services` gains
  `command`/`env`/`restart`; several components of one kind bind via an
  object keyed by component name. Implemented by the mintbot host and
  verified end to end on real systemd.

- The worked example is now `examples/sample-memory/`
  (`ext.example.com/sample-memory`, spec_version 0.4, fresh dates,
  re-signed with the public example key). The old name made a spec fixture
  look like a copy of the real `mintbot.ai/graph-memory` package, which lives
  in its own repository. The committed `example-signing.key` did not match
  the public key the example was signed with (the verify-out-of-the-box
  claim only held because `axp verify` needs no private key); the example is
  now signed with that very key and the key directory lists it. README: a
  "Sandboxing lifecycle scripts" section summarising the systemd +
  name-based egress recipe the reference host runs.

- SPEC 9.1 + HOST-GUIDE "Unmanaged installs": how a host may take a
  repository with no manifest at all (pinned commit, notify-only updates,
  a consent card that leads with what is missing, `promotable` once a
  manifest appears) without ever weakening the §8/§9 rules for manifests
  that exist.

- `sign_manifest(…, prev_private_key_pem=…)` / `axp sign --prev-key` /
  `axp release --prev-key`: the dual-signed rotation release (SPEC 8.3) can
  now be produced by the tooling instead of by hand; a re-sign always drops
  a stale `signature_prev`; the same key on both sides is refused.
- `axp verify --artifact FILE` checks that a file's sha256 is one the
  manifest signs (release.artifact or an archive target) before upload.
- SPEC: a published version is immutable (7.0); manifests SHOULD stay under
  64 KiB and hosts MAY cap artifact download / unpack sizes (3.1, 5.2); the
  `^`/`~` constraint semantics are spelled out and `axp.versions` is
  normative (4.3); no grace window for expired candidates and the
  once-then-monthly cadence also for failing sources (7.4); rotation
  tooling named (8.3). HOST-GUIDE: apply what you checked, re-install is an
  upgrade, errors are not nags, purge semantics, the wildcard-listener caveat
  of `IPAddressAllow`.

- SPEC 9: an origin that can never be the publisher's own (a code forge, a
  CDN) proves nothing about identity — hosts SHOULD require a signed
  manifest for such locators and name the foreign origin in the consent
  prompt; HOST-GUIDE covers the repository-locator resolution order.
- `schema/agent-extension-keys.schema.json` for the publisher key directory
  (SPEC 8.5); the manifest schema identifies as 0.4.
- `axp verify --keydir FILE` checks that the signing key is one the
  publisher lists for the extension; `examples/graph-memory/` ships a key
  directory so the check runs out of the box.
- `docs/HOST-GUIDE.md`: implementing a host profile by profile with the
  package calls that do the work, plus a pre-flight checklist.
- CI (GitHub Actions): tests + conformance on Python 3.10/3.13 with the
  `cryptography` wheel and openssl-only; the worked example round-trips
  through the CLI; both schemas validate their example documents.
- Package ships `py.typed`.
- SPEC v0.4 (draft, additive): publisher key directory
  `/.well-known/agent-extension-keys.json` as the second trust channel for
  key rotation and lost-key recovery (8.5); the tracked channel is host
  state preserved across updates (7.2); `valid_until` guidance — optional,
  generous windows, warn once then monthly, expired candidates refused
  (7.4); the consent ratchet for updates with normative coverage rules
  (7.6); `AXP_SPEC_VERSION` is the host's version, `AXP_ARTIFACT_DIR` is the
  running hook's own artifact (6.2); Managed profile evaluates
  `runtime_version` and `requires.extensions` with the 4.3 grammar (11).
- Reference implementation: `axp.versions` (the 4.3 constraint grammar and
  one ordering for semver + calver, pre-release aware), `axp.updates`
  (channel rule, policy grammar, freshness, `permissions_widened` with the
  7.6 coverage semantics), `select_target(runtime_versions=…)` honours
  `runtime_version`; `PinStore.decide()` is pure and `commit()` persists —
  a failed download or hook can no longer leave a pin behind; `decide()`
  takes the publisher key directory (`directory_keys`) and returns the new
  `recover` action; `parse_key_directory` / `key_directory_url`.
- CLI: `axp release --valid-days` defaults to 180 (0 omits `valid_until`);
  `axp target --runtime-version RUNTIME=VERSION`; new `axp keydir` writes
  the key directory document.
- Conformance: Trusted profile gains the key-directory rotation case
  (optional adapter method `evaluate_trust_with_directory`).
- Runtime profiles: `hermes` `runtime_version` is the Hermes package version
  (`0.20.0`), not the release date; the graph-memory example now says
  `>=0.18` (re-signed). Advisory enforcement is described as name-based
  egress through a host-run proxy (wildcards enforced) — the
  "wildcard → network not filtered" downgrade is gone.

- Publisher tooling: `axp init` writes a structurally valid v0.3 manifest
  skeleton (all-zero digest placeholders, posix target by default) and
  `axp release` performs a whole release in one step — explicit `--version`
  or `--bump major|minor|patch`, version-in-URL rewrite, real sha256 per
  archive target from `--artifact [runtime=]path`, `published_at` /
  `valid_until` stamping, optional `--key` signing, validation before
  anything is written (unsigned releases succeed with a loud warning).
- Reference implementation: the `axp` Python package (`axp.manifest`
  validation + target selection, `axp.jcs` RFC 8785 canonicalization,
  `axp.signing` ed25519 sign/verify with the TOFU `PinStore`) and the `axp`
  CLI (`validate | canonicalize | keygen | sign | verify | target`). No hard
  dependencies; signing works via the `cryptography` package or the openssl
  CLI.
- Conformance suite (`conformance/`): executable SPEC §11 checks for the
  Core and Trusted host profiles, runnable against any host through a
  three-method adapter (reference adapter included).
- The graph-memory example manifest is now really signed (with the
  committed, explicitly untrusted `example-signing.key`) so
  `axp verify examples/graph-memory/agent-extension.json` works out of the box.

## v0.3 (draft, 2026-08-19) — universality revision

Breaking (v0.2 → v0.3 migration table in SPEC §13):

- `identity.publisher` (DNS name) is required; the extension id is
  `<publisher>/<name>`. Key pinning, state and dependencies key on the id.
- `provides.persona` → `provides.prompts` (`persona` still read as alias).
- `requires.extensions` entries are objects `{ id, version }`.
- Filesystem scopes are runtime-neutral (`state`, `cache`, `config`,
  `secrets`, `workspace`, `system`); runtime scopes are namespaced
  (`hermes:skills:rw`).
- `signing.public_key` is the raw 32-byte ed25519 key, base64 (was ambiguous).
- `delivery.uninstall_command` is no longer the uninstall path: the host
  retains the unpacked artifact (`AXP_ARTIFACT_DIR`) and runs
  `lifecycle.uninstall` from there (`hermes-integration` keeps the field for
  legacy records).

Added:

- `posix` baseline runtime + `archive` delivery method (every host supports it).
- Host ↔ script contract (§6): standard `AXP_*` env, `AXP_CONFIG_FILE` dotenv
  handoff for config + secrets, exit-code semantics, health output.
- `permissions.network_ingress`, `permissions.secrets`, per-permission `reason`.
- `targets[].platforms`.
- `provides.mcp_servers`, `channels`, `model_providers`, `hooks`;
  `identity.keywords`, `identity.i18n`; `requires.commands`.
- Explicit forward-compatibility rule (§2.4) and namespacing (§2.3); schema
  made permissive where the rule says "ignore".
- Version-constraint grammar (§4.3).
- `updates.source.kind: forge` for non-GitHub forges; canonical filename and
  release-asset rules.
- Host conformance profiles (§11) and runtime profile documents
  (`docs/runtimes/`), moving all Hermes/OpenClaw specifics out of the core.
- `claude-code` runtime profile (draft).

## v0.2 (draft) — updates, channels, ed25519 signing + rotation, mandatory
   standalone lifecycle scripts.

## v0.1 (draft) — spec, JSON Schema, graph-memory example.
