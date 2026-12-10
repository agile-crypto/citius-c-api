# Full rule catalogue

Evidence paths are workspace-relative.
R-numbered rules reuse `citius-plans/GOLDEN_RULES.md`; Go-only lint claims do not apply.
No CI, hook or linter exists here. `build` = `cmake --build` fails; `test` = a local CTest entry.

## Layout

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| CAPI-18 | Header-only: no library sources, stubs or examples. Behaviour and its tests belong to citius-rust; a header change is a contract change it must follow. | `citius-c-api/README.md` (§ citius-c-api — the C contract for the Citius intent-based cryptographic API; § Conformance); `citius-c-api/CMakeLists.txt`; `citius-c-api/tests/CMakeLists.txt` | review |
| CAPI-1 | `agc_`/`AGC_` names; one header per service plus `_types.h`; AGC_API with the name on the declaration line; `agc_<verb>` reserved for RPCs. | `citius-c-api/docs/C_API_MAPPING.md` (§ D1 — Naming and file layout); `citius-c-api/conformance/tier1b_surface.py`; `citius-c-api/include/agc/agc_ext.h` | test/review |
| CAPI-17 | Synchronous API; no caller callbacks into policy, template or provider decisions. | `citius-c-api/include/agc/agc_core.h`; no function-pointer types in the service headers | review |

## Errors

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| CAPI-7 | Only AGC_OK (0) is success. Local codes -1..-99; wire codes -(1000+wire). Detail via thread-local `agc_last_error`; compare codes, not text. | `citius-c-api/include/agc/agc_core.h`; `citius-c-api/tools/gen_agc_types.py` (`main`); `citius-c-api/conformance/tier1_vocabulary.py` | test/review |
| CAPI-E1 | Iterator end is ITERATOR_EXHAUSTED; policy denial and a declined seed are AGC_OK with a negative field. | `citius-c-api/include/agc/agc_key.h` (`agc_list_keys`); `citius-c-api/include/agc/agc_policy.h` (`agc_evaluate_policy`); `citius-c-api/include/agc/agc_crypto.h` (`agc_seed_random`); `citius-c-api/conformance/DIVERGENCES.yaml` (`divergences["DV-03"]`) | review |

## Contracts

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| CAPI-3 | AGC_INIT every struct passed by pointer; keep tribool, optional-slice and timestamp presence; fixed-width integers. | `citius-c-api/include/agc/agc_abi.h` (`AGC_INIT`, `agc_tribool`, `agc_optional_slice`, `agc_timestamp`); `citius-c-api/tests/test_abi.c` (`main`) | test/review |
| CAPI-4 | Append-only within 1.x; int32 enums; append only to non-embedded structs; never change a union arm; non-zero unknown tail → ABI_MISMATCH. tier4 skips. | `citius-c-api/include/agc/agc_abi.h` (`AGC_ENUM32`); `citius-c-api/docs/agc_crypto.md` (§ Rules); `citius-c-api/conformance/tier4_abi_baseline.sh` | review |
| CAPI-5 | `agc_types.h` and `manifest.json` are generator output; change `LOCAL_ERROR_CODES` or the pin, then regenerate. | `citius-c-api/include/agc/agc_types.h`; `citius-c-api/tools/gen_agc_types.py` | test/review |
| CAPI-6 | Core RPCs follow the pin and `rpc_manifest.yaml`; deliberate differences go in `DIVERGENCES.yaml`; withdrawn ids are not reused. | `citius-c-api/conformance/rpc_manifest.yaml`; `citius-c-api/conformance/DIVERGENCES.yaml` (`divergences["DV-10"].rfc`); `citius-c-api/README.md` (§ Conformance) | test/review |
| CAPI-20 | `AGC_API_VERSION_*` is the single version source; a pin bump is one deliberate commit with regeneration, conformance and provenance update. | `citius-c-api/CMakeLists.txt`; `citius-c-api/conformance/DESCRIPTOR_PROVENANCE.md` (§ Bumping the pin; § review what changed (new enum values, new RPCs, ...) before committing) | review |
| CAPI-8 | Only context, session and iterators are library-owned; each has its own release; `*out_*` is NULL first; no `_free` on the data path. | `citius-c-api/include/agc/agc_core.h`; `citius-c-api/docs/agc_crypto.md` (§ Rules) | review |
| CAPI-19 | Records are descriptive; their pointers go into the response's `storage`; responses hold no library-owned strings. | `citius-c-api/include/agc/agc_key_types.h`; `citius-c-api/docs/agc_crypto.md` (§ Rules) | review |
| CAPI-9 | Size queries set every length before provider work; mutating key calls return a bound without mutating; GenerateRandom and decrypt/verify metadata opt-out are exceptions. | `citius-c-api/include/agc/agc_crypto_types.h`; `citius-c-api/include/agc/agc_key_types.h`; `citius-c-api/include/agc/agc_crypto.h` (`agc_generate_random`, `agc_decrypt`, `agc_verify`) | review |
| CAPI-10 | Metadata is encoded, encoding byte first (DV-16); decode is strict and rejects unknown kinds; WIRE_V1 lacks digest_hash (DV-15). | `citius-c-api/include/agc/agc_crypto_types.h`; `citius-c-api/include/agc/agc_metadata.h` (`agc_encoding`, `agc_metadata_decode`); `citius-c-api/conformance/DIVERGENCES.yaml` (`divergences["DV-15"]`, `divergences["DV-16"]`) | review |
| CAPI-16 | Proposals only in `agc_ext.h`: prefix, macro gate, not aggregated, outside tier1b; promote or delete. | `citius-c-api/include/agc/agc_ext.h` (`AGC_EXT_H`); `citius-c-api/tests/CMakeLists.txt` (`headers_c`); `citius-c-api/docs/PROTO_RFCS.md` (§ Proto RFCs) | build/review |

## Validation

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| CAPI-V1 | Field-number tags match the pin and `TAG_REGISTRY`; independent parameter tags stay unregistered; NONE is not explicit NO_PARAMS/NO_OUTPUT. | `citius-c-api/include/agc/agc_params.h`; `citius-c-api/conformance/tier1c_oneof_tags.py`; `citius-c-api/include/agc/agc_scope.h` | test/review |
| R3.2 | Never silently drop a request field or setting; unhonourable config → NOT_IMPLEMENTED; unknown tail → ABI_MISMATCH. Token presence is not consumption proof. | `citius-plans/GOLDEN_RULES.md`; `citius-c-api/include/agc/agc_core.h`; `citius-c-api/include/agc/agc_abi.h` (`AGC_INIT`) | review |

## Tests

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| CAPI-T1 | Every header compiles alone as C99/C11 (C++11 if available) with `-Werror`; layout tests use the exit-nonzero helpers and join the CMake list. | `citius-c-api/tests/CMakeLists.txt` (`headers_c`, `headers_cxx11`); `citius-c-api/tests/helpers/test_helpers.h` (`AGC_ASSERT`) | build |
| CAPI-T2 | Configure with protobuf and pyyaml; check `ctest -N` lists every conformance test; treat dropped conformance tests and tier4 skips as unverified. | `citius-c-api/tests/CMakeLists.txt` (`NAME`, `tier4_abi`); `citius-c-api/README.md` (§ Checking the headers) | review |
| R4.4 | Every new check needs a planted negative control, restored byte for byte. | `citius-plans/GOLDEN_RULES.md` | review |
| R4.5 | Never weaken expectations; agents do not edit conformance cases or `DIVERGENCES.yaml` to pass, or bless an ABI baseline. | `citius-plans/GOLDEN_RULES.md`; `citius-c-api/conformance/tier4_abi_baseline.sh` | review |
| R4.6 | Behaviour and crypto claims need citius-rust tests or independent vectors; header checks and golden vectors prove shape and encoding only. | `citius-plans/GOLDEN_RULES.md`; `citius-c-api/conformance/golden/gen_metadata_vectors.py` | review |

## Security

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| CAPI-11 | `valid` is 0 before work and an invalid result is non-OK; AEAD failure writes no plaintext; streaming decrypt output is unauthenticated until the closing call. | `citius-c-api/include/agc/agc_crypto_types.h`; `citius-c-api/include/agc/agc_crypto.h` (`agc_decrypt`); `citius-c-api/include/agc/agc_stream.h` | review |
| CAPI-12 | Thread-safe context, thread-confined session; handles die with the context; fork poisons inherited contexts until reinit. | `citius-c-api/include/agc/agc_core.h` | review |
| CAPI-14 | Callers zero exported material with `agc_secure_zero`; use `agc_ct_equal`, which is structural constant time only. | `citius-c-api/include/agc/agc_key.h` (`agc_export_key`); `citius-c-api/include/agc/agc_core.h` (`agc_secure_zero`, `agc_ct_equal`) | review |
| R5.2 | Non-extractable by default, irreversible once false; `extractable` is output-only in the headers. | `citius-plans/GOLDEN_RULES.md`; `citius-c-api/include/agc/agc_key_types.h` (`agc_key_info`) | review |
| R5.5 | Never log keys, PINs or credentials; provider configuration uses references such as `pin_env`. | `citius-plans/GOLDEN_RULES.md`; `citius-c-api/include/agc/agc_provider_types.h` (`agc_provider_instance`) | review |

## Style and commits

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| CAPI-ST1 | SPDX line, include guard, `extern "C"` wrapper, no compiler extensions; comments state ownership, storage and errors. | `citius-c-api/include/agc/agc_abi.h` (`AGC_ABI_H`); `citius-c-api/tests/CMakeLists.txt` (`headers_c`) | build/review |
| R6.1 | Comments explain why; no plan, finding, ticket, phase or commit-number notes. | `citius-plans/GOLDEN_RULES.md`; `citius-c-api/include/agc/agc_abi.h` | review |

## Retired when the repository became header-only

| ID | Was | Why retired |
|---|---|---|
| CAPI-2 | Keep `src/core`, `src/store`, `src/services`, `src/wire` layers separate | `src/` was removed; the repository is header-only |
| CAPI-13 | Validate pointers, counts and arithmetic before memory access | Validation code lives in citius-rust; header-level rejection rules are CAPI-9, CAPI-10, R3.2 |
| CAPI-15 | Stub crypto is test-only; LOCAL/REMOTE not implemented | No stub here; mode support is per implementation (`citius-c-api/include/agc/agc_core.h`) |
| R2.8 | Library code returns errors, never exits | No library code here; test helpers may exit by design |
