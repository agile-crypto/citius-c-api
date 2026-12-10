# Citius C API hard rules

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
