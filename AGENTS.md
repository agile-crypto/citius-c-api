# citius-c-api

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). -->

- **Purpose:** The `agc_*` C headers: the in-process C contract for the Citius API, mirroring the `caas.crypto.v1` proto, plus the generator and conformance checks that keep the two in step. It builds no library; implementations (citius-rust) ship the binary and install these headers.
- **Layout:**
  - `include/agc/` - the public headers: one per service plus its `*_types.h`, core and ABI headers, the generated `agc_types.h`; `agilecrypto.h` includes them all; `agc_ext.h` is opt-in extensions.
  - `tools/` - `gen_agc_types.py` (writes `agc_types.h` and `conformance/manifest.json`) and `refresh_descriptor.sh` (rebuilds the pinned descriptor with `buf`).
  - `conformance/` - the pinned descriptor `api_descriptor.binpb`, `DIVERGENCES.yaml`, `rpc_manifest.yaml`, the Tier 1/1b/1c Python checks, the Tier 4 ABI script, and `golden/` metadata vectors.
  - `tests/` - header-only checks: every header compiles alone as C99, C11 and C++11; `test_abi.c` and `test_scope_params.c` layout tests.
  - `docs/` - `C_API_MAPPING.md` (design rationale), `PROTO_RFCS.md`, and `history/`.
- **Build and test:** No CI workflow exists (there is no `.github/`). The README and `CMakeLists.txt` give: `cmake -S . -B build`, `cmake --build build` (fails if any header does not compile on its own, with `-Werror`), `ctest --test-dir build --output-on-failure`. Needs CMake 3.20+ and a C compiler (C++ compiler optional). The conformance tests need Python 3 with `protobuf` and `pyyaml`. Regenerate the vocabulary with `python3 tools/gen_agc_types.py`. No sibling checkout is needed.
- **Uses / used by:** Uses a descriptor built from agile-crypto/api `main` after v0.3.0 (`conformance/DESCRIPTOR_PROVENANCE.md:18-19`), copied in by hand. Used by citius-rust, which reads these headers and the descriptor from `../citius-c-api` at the revision in its `HEADERS_PIN`; behaviour tests live there (`tests/CMakeLists.txt:1-3`).
- **Pitfalls:**
  - `include/agc/agc_types.h` and `conformance/manifest.json` are generated; never edit them by hand (`include/agc/agc_types.h:6-8`, `tools/gen_agc_types.py:34-35`).
  - Without Python `protobuf`/`pyyaml`, CMake leaves the conformance tests out with only a status message, so `ctest` stays green (`tests/CMakeLists.txt:55-63`).
  - The Tier 4 ABI test passes without checking anything: there is no `conformance/abi-baseline.xml` yet, and the script exits 0 (`conformance/tier4_abi_baseline.sh:57-58`); it also needs `-DAGC_ABI_LIB=...`.
  - `agc_ext.h` fails with `#error` unless `AGC_ENABLE_PROPOSED_EXTENSIONS` is defined (`include/agc/agc_ext.h:23-24`); it is outside the RPC mapping.
  - Older notes describe a C stub backend under `src/`; it was removed (`README.md:11-12`). `tier1b_surface.py` now expects exactly 100 RPCs (`conformance/tier1b_surface.py:39`).
- **Ask the graph:**
  - `graphify query "how is agc_types.h generated from the pinned descriptor"`
  - `graphify explain "gen_agc_types.py"`
  - `graphify query "which RPC maps to agc_encrypt in rpc_manifest"`

<!-- factory-console:skills -->
## Project knowledge

- Design goals of Citius-Agent-Project: [citius-plans/DESIGN_GOALS.md](https://github.com/agile-crypto/citius-plans/blob/HEAD/DESIGN_GOALS.md). Read them before you plan, spec or review a change.
- This repo in Citius-Agent-Project: The agc_* C contract (headers) for the intent-based API, with its conformance suite.. Uses `api`. Used by `citius-rust`.
- People own the "About this repo" section of this file, outside these markers: purpose, layout, build and test, pitfalls.
- Find your way with the code graph before grepping: `graphify update .`, then `graphify query "..."` (`code-graph` skill). `graphify-out/` is local: never commit it.
- Learned something that will still be true next month? Propose it by a small docs-only pull request: facts about this repo go in "About this repo" (outside these markers, which the console rewrites), goals and decisions in the design goals file. Agent memory holds only short working notes.

## Skills

People and agents working here use these skills, kept in `.agents/skills/`. The factory console
installs and updates them from the project's catalog by pull request; change them there, not in this repo.

- `agilecrypto-contracts`: Use before planning, changing or reviewing a Citius interface that crosses repositories: public, provider or storage protobufs, generated bindings, SDK and C consumers, gRPC error mapping and golden rules R1–R6.
- `citius-c-api-conventions`: Use before changing, reviewing or planning citius-c-api, the header-only agc_* C contract for the Citius API with its pinned descriptor, generator and conformance checks, covering ABI, caller-allocated storage, ownership, error codes, RPC mapping, CMake/CTest and check limits.
- `citius-proto-sync`: Synchronize Citius protobuf contracts, generated Go/Python binding releases and consumers after a public API, provider or storage proto change. Use to review generation, publishing order, import paths, compatibility and source/output drift.
- `code-graph`: Use before grepping or reading many files in a repo: build or refresh the repo's graphify knowledge graph and ask it where something is defined, who calls it, what a change affects and how a flow runs; then read only what it points to.
- `factory-knowledge`: Use at the start of every card and whenever you are unsure what a project wants: where the project's design goals, each repo's facts and rules, the card's own history and your notes live, which one wins, and how to change what agents know (by pull request, never by memory).
- `intent-api-design`: Review Citius RPC, message, domain and SDK changes against the intent-based API: scopes, typed parameters, templates, properties, policy and metadata. Use before planning or reviewing public cryptographic contracts and their consumers.

## Rules

Hard rules for this repo. Each skill's `references/` folder holds the evidence and the exceptions.

### Citius C API hard rules

Evidence and check limits: `.agents/skills/citius-c-api-conventions/references/`.
The public surface is the header-only `agc_` C contract, not the historical `citius_*` draft.
There is no CI here: `test` means a local CTest entry, `build` means `cmake --build` fails.

| ID | Rule | Enforced |
|---|---|---|
| CAPI-1 | Keep `agc_`/`AGC_` names and one header per proto service, plus its `_types.h`, under `include/agc/`. Declare public functions with AGC_API and the name on the same line. Plain `agc_<verb>` names are reserved for real RPCs. | test/review |
| CAPI-3 | AGC_INIT every struct passed by pointer. Preserve absent/false/true (`agc_tribool`), absent vs empty bytes (`agc_optional_slice`), timestamp presence and fixed-width integers. | test/review |
| CAPI-4 | Within 1.x the ABI is append-only: keep enum values and int32 width (AGC_ENUM32), append fields only to structs not embedded in another, never change an existing union arm. A larger caller struct with a non-zero unknown tail gets ABI_MISMATCH. The tier4 gate skips today; it certifies nothing. | review |
| CAPI-5 | Never hand-edit `include/agc/agc_types.h` or `conformance/manifest.json`. Edit `LOCAL_ERROR_CODES` in `tools/gen_agc_types.py` or a reviewed descriptor pin, then regenerate. | test/review |
| CAPI-6 | Map core RPCs from the pinned descriptor and `rpc_manifest.yaml`; declare each deliberate difference in `DIVERGENCES.yaml`. Withdrawn DV ids are never reused. Tier 1b/1c are structural checks, not semantic proof. | test/review |
| CAPI-7 | Every RPC function returns `agc_rc`; only AGC_OK (0) is success. Local codes are -1..-99, wire codes -(1000+wire). Detail comes from thread-local `agc_last_error`; branch on codes, not strings. | test/review |
| CAPI-8 | Only `agc_ctx`, `agc_session` and the iterators are library-owned handles, each released by its own function. A function that hands out a handle sets `*out_*` to NULL first. Do not add `_free` functions on the data path. | review |
| CAPI-9 | The caller owns every output region. NULL or too small returns BUFFER_TOO_SMALL with every `*_len`/`storage_used` set, before any provider work or randomness. Mutating key calls return an upper bound and do not mutate. GenerateRandom (DV-02) and the decrypt/verify metadata opt-out are the exceptions. | review |
| CAPI-10 | OperationMetadata travels encoded, encoding byte first, as PROTOBUF or WIRE_V1 (DV-16). Store it with the artifact and pass it back unchanged. Decoding rejects an unset or unknown output kind. WIRE_V1 cannot carry digest_hash (DV-15). | review |
| CAPI-11 | Verification is fail-closed twice: `valid` is 0 before work and an invalid signature/MAC returns non-OK (DV-01). Streaming decrypt output before the closing call is unauthenticated; buffer it and discard it on failure. | review |
| CAPI-12 | Contexts are thread-safe; a session is confined to one thread. Handles die with their context. After fork, inherited contexts are poisoned; the child calls `agc_ctx_reinit_after_fork`. | review |
| CAPI-14 | Callers `agc_secure_zero` exported key material and other secrets. Use `agc_ct_equal` for out-of-band MAC/signature checks; it is constant-time in structure, not a hardware guarantee. | review |
| CAPI-16 | Proposals live only in `agc_ext.h`: `agc_ext_` prefix, AGC_ENABLE_PROPOSED_EXTENSIONS gate, not in `agilecrypto.h`, outside tier1b. On proto acceptance drop the prefix and move the function into the core header; delete rejected ones. | build/review |
| CAPI-17 | Keep the public API synchronous with no caller callbacks into policy, template or provider decisions. | review |
| CAPI-E1 | Iterator end is AGC_ERR_ITERATOR_EXHAUSTED. Policy denial (`allowed == 0`) and a declined seed (`success == 0`) are AGC_OK. | review |
| CAPI-V1 | Field-number tags must match the pin and `TAG_REGISTRY`; independent operation-parameter tags stay unregistered. NONE (0) is not explicit NO_PARAMS/NO_OUTPUT. | test/review |
| CAPI-T1 | Every header compiles alone as C99 and C11, and C++11 when a C++ compiler exists, with `-Wall -Wextra -Wpedantic -Werror`. New headers are picked up by the glob; new layout tests join the list in `tests/CMakeLists.txt`. | build |
| CAPI-T2 | Configure with Python protobuf and pyyaml installed and check with `ctest -N` that every conformance script and `tier4_abi` is registered. A missing conformance test or a tier4 "skipping" line is not a pass. | review |
| CAPI-ST1 | Each header has the SPDX line, an include guard and an `extern "C"` wrapper; no compiler extensions. Comments state ownership, storage and error semantics. | build/review |
| R3.2 | Never silently drop a request field or setting. A context setting the implementation cannot honour fails with NOT_IMPLEMENTED; an unknown non-zero struct tail fails with ABI_MISMATCH. | review |
| R5.2 | Keys are non-extractable by default, and once false always false. The headers expose `extractable` only as output; do not add a request knob that weakens this. | review |
| R5.5 | Never log key bytes, PINs or credentials. Provider configuration uses indirection such as `pin_env`, never literal secrets. | review |
| R4.4 | Every new check needs a negative control; restore it byte for byte. | review |
| R4.5 | Never loosen tests to pass. Agents do not edit conformance cases or `DIVERGENCES.yaml` to go green, or bless an ABI baseline. | review |
| R4.6 | Behaviour and crypto claims need citius-rust tests or independent vectors. Header checks and golden metadata vectors prove shape and encoding only. | review |
| R6.1 | New comments explain why; no plan, finding, ticket, phase or commit-number notes. Existing ones are findings, not examples. | review |
| CAPI-18 | The repository stays header-only: no library sources, stubs or examples. A header change is a contract change that citius-rust must follow. | review |
| CAPI-19 | Records are descriptive only: their variable-length fields point into the enclosing response's `storage`, and only response types own `storage`/`storage_used`. Responses hold no library-owned strings. | review |
| CAPI-20 | `AGC_API_VERSION_*` in `agc_abi.h` is the single version source; CMake and pkg-config read it. A pin bump is one deliberate commit: refresh, regenerate, run conformance, update `DESCRIPTOR_PROVENANCE.md`. | review |

Retired when the repository became header-only: CAPI-2 (no `src/` layers), CAPI-13 (validation code moved to citius-rust),
CAPI-15 (no stub crypto), R2.8 (no library code that could exit or abort).

More rules: `.agents/skills/agilecrypto-contracts/RULES.md`.
<!-- /factory-console:skills -->
