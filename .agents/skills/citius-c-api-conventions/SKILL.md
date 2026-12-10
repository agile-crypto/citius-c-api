---
name: citius-c-api-conventions
description: "Use before changing, reviewing or planning citius-c-api, the header-only agc_* C contract for the Citius API with its pinned descriptor, generator and conformance checks, covering ABI, caller-allocated storage, ownership, error codes, RPC mapping, CMake/CTest and check limits."
---

# Citius C API conventions

## What this repository is

Snapshot: `citius-c-api` at `528f950`.
The repository is header-only. It holds the `agc_*` C contract, the vocabulary generator and a conformance suite.
It builds no library. citius-rust implements the headers and ships `libagilecrypto`.
Behaviour tests (its C suite, ASan/UBSan, TSan) run in citius-rust, not here.
The old C stub backend (`src/`), examples and `libagilecrypto.so` build were removed in `6a8baa3`.
API version is 1.0 (`AGC_API_VERSION_*` in `agc_abi.h`, the single version source).
Only `AGC_MODE_EMBEDDED` is required; an implementation may refuse LOCAL/REMOTE with NOT_IMPLEMENTED.

The pinned descriptor comes from `agile-crypto/api` commit `7da2c0e9cff65827f23b51266238e7f4c65a9a76` (`main` after v0.3.0).
Its SHA-256 is `b45beaee459f1619e4139f05608b8a0c432617e5d9807a90332a2d46af73f154`; the file and `manifest.json` agree.
It has 100 RPCs. `api/proto` on main is the same commit, also 100 RPCs.
UpdateKeyState, MAC streaming and CancelOperation are core RPCs now; `agc_ext.h` is empty.
`docs/history/` holds the reconciliation plan and old audits. They are history, not current requirements.

## Layout map

| Path | Owns | Notes |
|---|---|---|
| `include/agc/agc_abi.h` | Visibility, version macros, AGC_ENUM32, AGC_INIT/AGC_FIELD_FITS, scalar and presence types, bounds | Hand-written; C standard headers only |
| `include/agc/agc_types.h` | Enums, `agc_rc` codes, `agc_<enum>_name`/`_from_name` declarations | Generated; never edit |
| `include/agc/agc_scope.h`, `agc_params.h`, `agc_algorithm_params.h` | Scope, operation-parameter and algorithm-detail tagged unions | ABI/types only |
| `include/agc/agc_core.h` | Conventions, context, errors, memory hygiene, sessions, handle typedefs | ABI/types only |
| `include/agc/agc_metadata.h` | Caller-allocated OperationMetadata, PROTOBUF/WIRE_V1 encodings, envelope | Core |
| `include/agc/agc_<svc>.h` + `agc_<svc>_types.h` | Functions of one service; its request, response and record structs | key, crypto, stream, establish, policy, discovery, provider |
| `include/agc/agilecrypto.h` | Aggregate include of everything except `agc_ext.h` | |
| `include/agc/agc_ext.h` | Opt-in proposals, `#error` without AGC_ENABLE_PROPOSED_EXTENSIONS | Empty today |
| `tools/` | `gen_agc_types.py`, `refresh_descriptor.sh` (needs `buf`) | Both write into the repo |
| `conformance/` | Pin and provenance, `rpc_manifest.yaml`, `DIVERGENCES.yaml`, generated `manifest.json`, Tier 1/1b/1c scripts, Tier 4 ABI script, `golden/` metadata vectors | Python protobuf + PyYAML |
| `tests/` | Standalone-header compile, `test_abi.c`, `test_scope_params.c`, helpers | Headers only, no library |
| `cmake/`, `docs/` | Cflags-only `agc-headers.pc`; mapping rationale, data-path rules, metadata design, RFCs | |

There is no `src/`, no library target, no examples and no `.github/`.
See [architecture](./references/architecture.md) for header dependencies and what lives in citius-rust.

## Before you change code

1. Read [hard rules](./RULES.md), the affected header, its `_types.h` and [contracts](./references/contracts.md).
2. Find the RPC in `conformance/rpc_manifest.yaml` and read the proto at the pinned commit.
3. Compare the header, `DIVERGENCES.yaml` and `docs/agc_crypto.md`; the headers are the source of truth.
4. Decide the caller storage and size-query behaviour. Only `agc_ctx`, `agc_session` and iterators are handles.
5. Check optional presence and oneof tags; NONE is not explicit NO_PARAMS/NO_OUTPUT.
6. Keep the ABI append-only and size-aware; mind the embedded-struct rule.
7. A header change is a contract change for citius-rust; say so in the plan.
8. Read [security](./references/security.md) and [findings](./references/findings.md) for known gaps.

Vocabulary changes go through `tools/gen_agc_types.py`, never header edits. It rewrites `agc_types.h` and `manifest.json` in place.
For a read-only determinism check, run it on a `git archive` copy; at `528f950` both outputs matched byte for byte.
A pin bump is a deliberate commit: refresh, regenerate, run conformance, update `DESCRIPTOR_PROVENANCE.md`.
Changes to conformance cases, `DIVERGENCES.yaml` or an ABI baseline need maintainer review, not agent fixes.

## Before you commit

Run from the repository root with a separate build directory:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

The build compiles every header alone as C99 and C11, and C++11 if a C++ compiler exists, with `-Werror`.
CTest has 9 entries: `test_abi` and `test_scope_params` as C99 and C11, four conformance scripts, and `tier4_abi`.
Python 3 needs `protobuf` and `pyyaml`. Without them CMake drops the four conformance tests and CTest stays green.
`tier4_abi` exits 0 without libabigail, without `-DAGC_ABI_LIB=...`, or without a baseline; none is committed.
Checked on 2026-12-10 with CMake 4.5.1, GCC 16.2.1 and Python 3.14.7: 9/9 passed, no C++ compiler, tier4 skipped.
There is no CI workflow, git hook or Makefile. Every gate is local.
See [checks](./references/checks.md) for options, prerequisites and limits.

## Most important rules

1. **CAPI-18:** Header-only. No library code here; behaviour belongs to citius-rust.
2. **CAPI-1:** `agc_`/`AGC_` names, one header per service plus `_types.h`, AGC_API on the declaration line.
3. **CAPI-3:** AGC_INIT every struct passed by pointer; keep explicit optional presence.
4. **CAPI-4:** Append-only ABI within 1.x; never grow an embedded struct or change a union arm.
5. **CAPI-5:** Never hand-edit `agc_types.h` or `manifest.json`.
6. **CAPI-6:** Map core RPCs from the pin; declare every deliberate divergence.
7. **CAPI-7:** Branch on exact `agc_rc`; only AGC_OK is success.
8. **CAPI-8:** Only context, session and iterators are library-owned; no `_free` on the data path.
9. **CAPI-9:** Size queries set every length and do no provider work; mutating calls return a bound.
10. **CAPI-19:** Records point into the enclosing response's `storage`; responses hold no library strings.
11. **CAPI-10:** Metadata travels encoded, encoding byte first; store it with the artifact.
12. **CAPI-11:** Verification is fail-closed twice; streaming decrypt output is unauthenticated until Final.
13. **CAPI-T1:** Every header compiles alone as C99/C11/C++11 with `-Werror`.
14. **R3.2:** Never silently ignore a request field or context setting.

The [full rule catalogue](./references/rules.md) has evidence for each ID and the retired IDs.
Shared R-numbered rules keep their `citius-plans/GOLDEN_RULES.md` IDs.


## Reference files

- [Architecture and header layout](./references/architecture.md)
- [Full rule catalogue](./references/rules.md)
- [ABI, storage, ownership and mapping contracts](./references/contracts.md)
- [Build/check commands and enforcement](./references/checks.md)
- [Security contract and limits](./references/security.md)
- [Findings](./references/findings.md)
