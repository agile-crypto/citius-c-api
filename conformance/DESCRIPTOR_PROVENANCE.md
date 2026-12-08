# Pinned proto descriptor

`api_descriptor.binpb` is a compiled `FileDescriptorSet` (protobuf binary
form) covering the 35 files that make up the public `caas.crypto.v1` surface:
`api/types/*`, `api/messages/*`, `api/services/*`, `api/api.proto`, and their
`google.protobuf`, `google.api` and `buf.validate` dependencies.

It is the **pinned source of truth** for `tools/gen_agc_types.py` and for the
Tier 1 conformance checks in this directory. `citius-c-api` does not depend on
a sibling checkout of `citius-server` at build time or generate time — this
file is the whole dependency, vendored in binary form so it cannot silently
drift.

## Current pin

| | |
|---|---|
| Source repo | `agile-crypto/api` |
| Source tag | none: `main` after `v0.3.0` (no release has these RPCs yet) |
| Source commit | `7da2c0e9cff65827f23b51266238e7f4c65a9a76` |
| Source path | `proto/` (files at its top level; recorded under `api/`, see below) |
| `shasum -a 256 api_descriptor.binpb` | `b45beaee459f1619e4139f05608b8a0c432617e5d9807a90332a2d46af73f154` |
| Pinned on | 2026-11-24 |

`agile-crypto/api` keeps its files at the top of `proto/`, while citius-server
kept them under `api/`. The descriptor names them `api/...` either way, as
`tools/gen_agc_types.py` and the conformance checks expect:
`tools/refresh_descriptor.sh` copies the files under `api/` and rewrites
their imports of each other. The messages are those of the pinned commit, unchanged.

Since `v0.3.0` (`2eb364a`), `main` adds two RPCs and changes no existing
message: `CryptoService.VerifyWithPublicKey` and
`CryptoPolicyService.ListAllowedAlgorithms`, plus documentation of the
field-presence convention. citius-core implements both on its `main`. Repin
to the release tag that contains `7da2c0e` once there is one.

The pin before `v0.3.0` was citius-server `476f9dd` (2026-08-24), one release
behind: v0.3.0 adds the digest-hash fields, and v0.2.0 before it about 218
other breaking changes.

## Bumping the pin

Regenerating this file is a **deliberate, explicit commit**, never a build-time
side effect:

```sh
tools/refresh_descriptor.sh /path/to/citius-server/proto
git diff --stat conformance/api_descriptor.binpb
# review what changed (new enum values, new RPCs, ...) before committing
```

Then re-run `tools/gen_agc_types.py` and the Tier 1 conformance suite, and
update the table above.
