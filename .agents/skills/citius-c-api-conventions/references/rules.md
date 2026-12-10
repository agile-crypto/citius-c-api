# Full rule catalogue

Snapshot: `citius-c-api` `528f950`. Evidence paths are workspace-relative.
R-numbered rules reuse `citius-plans/GOLDEN_RULES.md`; Go-only lint claims do not apply.
No CI, hook or linter exists here. `build` = `cmake --build` fails; `test` = a local CTest entry.

## Layout

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| CAPI-18 | Header-only: no library sources, stubs or examples. Behaviour and its tests belong to citius-rust; a header change is a contract change it must follow. | `citius-c-api/README.md:8`, `:84`; `citius-c-api/CMakeLists.txt:3`; `citius-c-api/tests/CMakeLists.txt:1` | review |
| CAPI-1 | `agc_`/`AGC_` names; one header per service plus `_types.h`; AGC_API with the name on the declaration line; `agc_<verb>` reserved for RPCs. | `citius-c-api/docs/C_API_MAPPING.md:25`; `citius-c-api/conformance/tier1b_surface.py:52`; `citius-c-api/include/agc/agc_ext.h:4` | test/review |
| CAPI-17 | Synchronous API; no caller callbacks into policy, template or provider decisions. | `citius-c-api/include/agc/agc_core.h:11`; no function-pointer types in the service headers | review |

## Errors

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| CAPI-7 | Only AGC_OK (0) is success. Local codes -1..-99; wire codes -(1000+wire). Detail via thread-local `agc_last_error`; compare codes, not text. | `citius-c-api/include/agc/agc_core.h:13`, `:219`; `citius-c-api/tools/gen_agc_types.py:41`, `:206`; `citius-c-api/conformance/tier1_vocabulary.py:13` | test/review |
| CAPI-E1 | Iterator end is ITERATOR_EXHAUSTED; policy denial and a declined seed are AGC_OK with a negative field. | `citius-c-api/include/agc/agc_key.h:63`; `citius-c-api/include/agc/agc_policy.h:93`; `citius-c-api/include/agc/agc_crypto.h:108`; `citius-c-api/conformance/DIVERGENCES.yaml:64` | review |

## Contracts

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| CAPI-3 | AGC_INIT every struct passed by pointer; keep tribool, optional-slice and timestamp presence; fixed-width integers. | `citius-c-api/include/agc/agc_abi.h:83`, `:113`, `:140`, `:196`; `citius-c-api/tests/test_abi.c:15` | test/review |
| CAPI-4 | Append-only within 1.x; int32 enums; append only to non-embedded structs; never change a union arm; non-zero unknown tail → ABI_MISMATCH. tier4 skips. | `citius-c-api/include/agc/agc_abi.h:66`, `:68`, `:80`; `citius-c-api/docs/agc_crypto.md:80`; `citius-c-api/conformance/tier4_abi_baseline.sh:56` | review |
| CAPI-5 | `agc_types.h` and `manifest.json` are generator output; change `LOCAL_ERROR_CODES` or the pin, then regenerate. | `citius-c-api/include/agc/agc_types.h:6`; `citius-c-api/tools/gen_agc_types.py:16`, `:43` | test/review |
| CAPI-6 | Core RPCs follow the pin and `rpc_manifest.yaml`; deliberate differences go in `DIVERGENCES.yaml`; withdrawn ids are not reused. | `citius-c-api/conformance/rpc_manifest.yaml:1`; `citius-c-api/conformance/DIVERGENCES.yaml:1`, `:172`; `citius-c-api/README.md:72` | test/review |
| CAPI-20 | `AGC_API_VERSION_*` is the single version source; a pin bump is one deliberate commit with regeneration, conformance and provenance update. | `citius-c-api/CMakeLists.txt:7`; `citius-c-api/conformance/DESCRIPTOR_PROVENANCE.md:43`, `:52` | review |
| CAPI-8 | Only context, session and iterators are library-owned; each has its own release; `*out_*` is NULL first; no `_free` on the data path. | `citius-c-api/include/agc/agc_core.h:16`, `:25`; `citius-c-api/docs/agc_crypto.md:22` | review |
| CAPI-19 | Records are descriptive; their pointers go into the response's `storage`; responses hold no library-owned strings. | `citius-c-api/include/agc/agc_key_types.h:25`; `citius-c-api/docs/agc_crypto.md:38`, `:154` | review |
| CAPI-9 | Size queries set every length before provider work; mutating key calls return a bound without mutating; GenerateRandom and decrypt/verify metadata opt-out are exceptions. | `citius-c-api/include/agc/agc_crypto_types.h:11`; `citius-c-api/include/agc/agc_key_types.h:34`; `citius-c-api/include/agc/agc_crypto.h:42`, `:99` | review |
| CAPI-10 | Metadata is encoded, encoding byte first (DV-16); decode is strict and rejects unknown kinds; WIRE_V1 lacks digest_hash (DV-15). | `citius-c-api/include/agc/agc_crypto_types.h:22`; `citius-c-api/include/agc/agc_metadata.h:39`, `:196`; `citius-c-api/conformance/DIVERGENCES.yaml:185`, `:201` | review |
| CAPI-16 | Proposals only in `agc_ext.h`: prefix, macro gate, not aggregated, outside tier1b; promote or delete. | `citius-c-api/include/agc/agc_ext.h:15`, `:23`; `citius-c-api/tests/CMakeLists.txt:24`; `citius-c-api/docs/PROTO_RFCS.md:14` | build/review |

## Validation

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| CAPI-V1 | Field-number tags match the pin and `TAG_REGISTRY`; independent parameter tags stay unregistered; NONE is not explicit NO_PARAMS/NO_OUTPUT. | `citius-c-api/include/agc/agc_params.h:12`, `:20`; `citius-c-api/conformance/tier1c_oneof_tags.py:14`, `:31`; `citius-c-api/include/agc/agc_scope.h:172` | test/review |
| R3.2 | Never silently drop a request field or setting; unhonourable config → NOT_IMPLEMENTED; unknown tail → ABI_MISMATCH. Token presence is not consumption proof. | `citius-plans/GOLDEN_RULES.md:45`; `citius-c-api/include/agc/agc_core.h:182`; `citius-c-api/include/agc/agc_abi.h:75` | review |

## Tests

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| CAPI-T1 | Every header compiles alone as C99/C11 (C++11 if available) with `-Werror`; layout tests use the exit-nonzero helpers and join the CMake list. | `citius-c-api/tests/CMakeLists.txt:5`, `:19`, `:28`, `:39`; `citius-c-api/tests/helpers/test_helpers.h:14` | build |
| CAPI-T2 | Configure with protobuf and pyyaml; expect 9 entries; treat dropped conformance tests and tier4 skips as unverified. | `citius-c-api/tests/CMakeLists.txt:53`, `:63`, `:70`; `citius-c-api/README.md:43` | review |
| R4.4 | Every new check needs a planted negative control, restored byte for byte. | `citius-plans/GOLDEN_RULES.md:57` | review |
| R4.5 | Never weaken expectations; agents do not edit conformance cases or `DIVERGENCES.yaml` to pass, or bless an ABI baseline. | `citius-plans/GOLDEN_RULES.md:58`; `citius-c-api/conformance/tier4_abi_baseline.sh:13` | review |
| R4.6 | Behaviour and crypto claims need citius-rust tests or independent vectors; header checks and golden vectors prove shape and encoding only. | `citius-plans/GOLDEN_RULES.md:59`; `citius-c-api/conformance/golden/gen_metadata_vectors.py:8` | review |

## Security

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| CAPI-11 | `valid` is 0 before work and an invalid result is non-OK; AEAD failure writes no plaintext; streaming decrypt output is unauthenticated until the closing call. | `citius-c-api/include/agc/agc_crypto_types.h:129`; `citius-c-api/include/agc/agc_crypto.h:39`; `citius-c-api/include/agc/agc_stream.h:34` | review |
| CAPI-12 | Thread-safe context, thread-confined session; handles die with the context; fork poisons inherited contexts until reinit. | `citius-c-api/include/agc/agc_core.h:28`, `:36`, `:195` | review |
| CAPI-14 | Callers zero exported material with `agc_secure_zero`; use `agc_ct_equal`, which is structural constant time only. | `citius-c-api/include/agc/agc_key.h:141`; `citius-c-api/include/agc/agc_core.h:231`, `:236` | review |
| R5.2 | Non-extractable by default, irreversible once false; `extractable` is output-only in the headers. | `citius-plans/GOLDEN_RULES.md:67`; `citius-c-api/include/agc/agc_key_types.h:141` | review |
| R5.5 | Never log keys, PINs or credentials; provider configuration uses references such as `pin_env`. | `citius-plans/GOLDEN_RULES.md:70`; `citius-c-api/include/agc/agc_provider_types.h:154` | review |

## Style and commits

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| CAPI-ST1 | SPDX line, include guard, `extern "C"` wrapper, no compiler extensions; comments state ownership, storage and errors. | `citius-c-api/include/agc/agc_abi.h:1`, `:16`, `:23`; `citius-c-api/tests/CMakeLists.txt:22` | build/review |
| R6.1 | Comments explain why; no plan, finding, ticket, phase or commit-number notes. | `citius-plans/GOLDEN_RULES.md:76`; `citius-c-api/include/agc/agc_abi.h:7` | review |

## Retired at 528f950

| ID | Was | Why retired |
|---|---|---|
| CAPI-2 | Keep `src/core`, `src/store`, `src/services`, `src/wire` layers separate | `src/` was removed; the repository is header-only |
| CAPI-13 | Validate pointers, counts and arithmetic before memory access | Validation code lives in citius-rust; header-level rejection rules are CAPI-9, CAPI-10, R3.2 |
| CAPI-15 | Stub crypto is test-only; LOCAL/REMOTE not implemented | No stub here; mode support is per implementation (`citius-c-api/include/agc/agc_core.h:45`) |
| R2.8 | Library code returns errors, never exits | No library code here; test helpers may exit by design |
