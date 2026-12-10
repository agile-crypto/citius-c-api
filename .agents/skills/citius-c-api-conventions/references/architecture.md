# Architecture

Evidence paths are workspace-relative.
The graphify graph was queried for orientation; headers, CMake and scripts were then read.

## What lives here and what does not

This repository is the C contract only. It builds no library and links nothing
(`citius-c-api/CMakeLists.txt`; `citius-c-api/README.md` (§ citius-c-api — the C contract for the Citius intent-based cryptographic API)).
citius-rust implements the headers, ships `libagilecrypto` and tests the behaviour
with its own C suite, plain and under ASan/UBSan and TSan (`citius-c-api/README.md` (§ Conformance)).
None of that can be checked from this tree. Treat behaviour claims as citius-rust facts.
The C stub backend, examples and the shared library build were removed when the repository became
header-only; `src/agc_internal.h` and `agc__` internals no longer exist.

The headers borrow the seven service names of `caas.crypto.v1`. There is no transport, no gRPC
client and no provider SPI here. Deployment mode is a context property; an implementation may
offer only AGC_MODE_EMBEDDED (`citius-c-api/include/agc/agc_core.h`).

## Header layers

| Layer | Owns | Includes | Evidence |
|---|---|---|---|
| ABI infrastructure | AGC_API, version, AGC_ENUM32, AGC_INIT, AGC_FIELD_FITS, scalar/presence types | C standard headers | `citius-c-api/include/agc/agc_abi.h` (`AGC_API_VERSION_MAJOR`, `AGC_API_VERSION_STRING`, `AGC_ENUM32`, `AGC_INIT`, `AGC_FIELD_FITS`) |
| Generated vocabulary | Enums, `agc_rc` codes, name/from_name declarations | `agc_abi.h` | `citius-c-api/include/agc/agc_types.h` (`AGC_TYPES_H`) |
| Tagged unions | Scope, operation parameters, algorithm details | ABI and types | `citius-c-api/include/agc/agc_scope.h` (`AGC_SCOPE_H`); `citius-c-api/include/agc/agc_params.h` (`AGC_PARAMS_H`); `citius-c-api/include/agc/agc_algorithm_params.h` (`AGC_ALGORITHM_PARAMS_H`) |
| Core runtime contract | Conventions, context, errors, memory hygiene, sessions, handle typedefs | ABI and types | `citius-c-api/include/agc/agc_core.h` (`AGC_CORE_H`) |
| Metadata | Caller-allocated OperationMetadata, two encodings, envelope | ABI, types, core | `citius-c-api/include/agc/agc_metadata.h` (`AGC_METADATA_H`, `agc_encoding`) |
| Service types | Request, response and record structs per service | Core plus the unions they use | `citius-c-api/include/agc/agc_key_types.h` (`AGC_KEY_TYPES_H`); `citius-c-api/include/agc/agc_crypto_types.h` (`AGC_CRYPTO_TYPES_H`) |
| Service functions | AGC_API entry points per service | Core and own `_types.h` | `citius-c-api/include/agc/agc_key.h` (`AGC_KEY_H`); `citius-c-api/include/agc/agc_crypto.h` (`AGC_CRYPTO_H`) |
| Aggregate | Every header except `agc_ext.h` | All of the above | `citius-c-api/include/agc/agilecrypto.h` (`AGILECRYPTO_H`) |
| Extensions | Proposed, non-RPC constructs; empty today | Core, params | `citius-c-api/include/agc/agc_ext.h` (`AGC_EXT_H`) |

Cross-service type use is explicit: establish types include key types, provider types include
key types for `agc_impl_props`, stream types include crypto types
(`citius-c-api/include/agc/agc_establish_types.h` (`AGC_ESTABLISH_TYPES_H`); `citius-c-api/include/agc/agc_provider_types.h` (`AGC_PROVIDER_TYPES_H`),
`citius-c-api/include/agc/agc_stream_types.h` (`AGC_STREAM_TYPES_H`)). No tool enforces the include graph.
The standalone-compile build only proves each header includes what it needs.

## Service headers

| Header pair | Proto service |
|---|---|
| `agc_key.h` / `agc_key_types.h` | KeyManagementService |
| `agc_crypto.h` / `agc_crypto_types.h` | CryptoService |
| `agc_stream.h` / `agc_stream_types.h` | StreamingCryptoService |
| `agc_establish.h` / `agc_establish_types.h` | KeyEstablishmentService |
| `agc_policy.h` / `agc_policy_types.h` | CryptoPolicyService |
| `agc_discovery.h` / `agc_discovery_types.h` | AlgorithmDiscoveryService |
| `agc_provider.h` / `agc_provider_types.h` | ProviderService |

Per-service RPC counts come from the pin and are asserted by tier1b (`citius-c-api/conformance/tier1b_surface.py`).
Some header banners still state older counts; see findings.

## Build products

The only CMake target is the INTERFACE library `agc_headers` (alias `agc::headers`).
Install copies `include/agc/*.h` and a cflags-only `agc-headers.pc`
(`citius-c-api/CMakeLists.txt` (`agc_headers`, `agc`); `citius-c-api/cmake/agc-headers.pc.in`).
The project version is read from `AGC_API_VERSION_*` in `agc_abi.h` (`citius-c-api/CMakeLists.txt`).
Applications normally get headers from the implementation's install (`citius-c-api/README.md` (§ Checking the headers)).

## Generated and pinned inputs

```
api/proto@<pinned commit> --refresh_descriptor.sh (buf)--> conformance/api_descriptor.binpb
api_descriptor.binpb + LOCAL_ERROR_CODES --gen_agc_types.py--> include/agc/agc_types.h, conformance/manifest.json
```

Both steps are manual. Neither runs during `cmake --build`
(`citius-c-api/tools/refresh_descriptor.sh`; `citius-c-api/tools/gen_agc_types.py`).
`rpc_manifest.yaml`, `DIVERGENCES.yaml` and the oneof `TAG_REGISTRY` are hand-maintained and
checked by the conformance scripts.

## Boundary-pattern mapping

The patterns are described in [citius-boundary-pattern](https://github.com/agile-crypto/citius-core/blob/HEAD/.agents/skills/citius-boundary-pattern/SKILL.md).
Only the ABI-visible parts apply; Go depguard rules do not.

| Pattern | Use in the C contract | Evidence |
|---|---|---|
| Ports/adapters | The headers are the port; citius-rust is the adapter. No provider SPI header | `citius-c-api/README.md` (§ citius-c-api — the C contract for the Citius intent-based cryptographic API) |
| Functional options | Versioned request structs with AGC_INIT; no option callbacks | `citius-c-api/include/agc/agc_abi.h` (`AGC_INIT`) |
| Structured errors | Flat `agc_rc` plus a thread-local detail record with domain, reason and failed check | `citius-c-api/include/agc/agc_core.h` (`agc_error_detail`) |
| Storage/domain wrapper | Records are caller-owned snapshots; the key never leaves the key store behind `agc_ctx` | `citius-c-api/include/agc/agc_key_types.h` |
| Per-request factories | One context binds policy, catalog and providers; no per-request factory in the ABI | `citius-c-api/include/agc/agc_core.h` (`AGC_CORE_H`) |
| Audit | `agc_session_id` and `reason` strings aid correlation; no audit API | `citius-c-api/include/agc/agc_stream.h` (`agc_cancel_operation`) |

Do not translate Go-only golden rules into claims of C enforcement.
Reuse language-independent golden IDs (no dropped inputs, secret logging, negative controls,
test integrity, comment hygiene) where they apply.
