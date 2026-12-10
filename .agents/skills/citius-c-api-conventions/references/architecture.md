# Architecture

Snapshot: `citius-c-api` `528f950`. Evidence paths are workspace-relative.
The graphify graph was queried for orientation; headers, CMake and scripts were then read.

## What lives here and what does not

This repository is the C contract only. It builds no library and links nothing
(`citius-c-api/CMakeLists.txt:3`, `citius-c-api/README.md:8`).
citius-rust implements the headers, ships `libagilecrypto` and tests the behaviour
with its own C suite, plain and under ASan/UBSan and TSan (`citius-c-api/README.md:84`).
None of that can be checked from this tree. Treat behaviour claims as citius-rust facts.
The C stub backend, examples and the shared library build were removed in `6a8baa3`
("Make citius-c-api header-only"); `src/agc_internal.h` and `agc__` internals no longer exist.

The headers borrow the seven service names of `caas.crypto.v1`. There is no transport, no gRPC
client and no provider SPI here. Deployment mode is a context property; an implementation may
offer only AGC_MODE_EMBEDDED (`citius-c-api/include/agc/agc_core.h:45`).

## Header layers

| Layer | Owns | Includes | Evidence |
|---|---|---|---|
| ABI infrastructure | AGC_API, version, AGC_ENUM32, AGC_INIT, AGC_FIELD_FITS, scalar/presence types | C standard headers | `citius-c-api/include/agc/agc_abi.h:44`, `:60`, `:66`, `:83`, `:94` |
| Generated vocabulary | Enums, `agc_rc` codes, name/from_name declarations | `agc_abi.h` | `citius-c-api/include/agc/agc_types.h:6`, `:25` |
| Tagged unions | Scope, operation parameters, algorithm details | ABI and types | `citius-c-api/include/agc/agc_scope.h:23`, `citius-c-api/include/agc/agc_params.h:41`, `citius-c-api/include/agc/agc_algorithm_params.h:31` |
| Core runtime contract | Conventions, context, errors, memory hygiene, sessions, handle typedefs | ABI and types | `citius-c-api/include/agc/agc_core.h:11`, `:59` |
| Metadata | Caller-allocated OperationMetadata, two encodings, envelope | ABI, types, core | `citius-c-api/include/agc/agc_metadata.h:24`, `:39` |
| Service types | Request, response and record structs per service | Core plus the unions they use | `citius-c-api/include/agc/agc_key_types.h:53`, `citius-c-api/include/agc/agc_crypto_types.h:37` |
| Service functions | AGC_API entry points per service | Core and own `_types.h` | `citius-c-api/include/agc/agc_key.h:29`, `citius-c-api/include/agc/agc_crypto.h:23` |
| Aggregate | Every header except `agc_ext.h` | All of the above | `citius-c-api/include/agc/agilecrypto.h:28` |
| Extensions | Proposed, non-RPC constructs; empty today | Core, params | `citius-c-api/include/agc/agc_ext.h:23`, `:34` |

Cross-service type use is explicit: establish types include key types, provider types include
key types for `agc_impl_props`, stream types include crypto types
(`citius-c-api/include/agc/agc_establish_types.h:52`, `citius-c-api/include/agc/agc_provider_types.h:52`,
`citius-c-api/include/agc/agc_stream_types.h:60`). No tool enforces the include graph.
The standalone-compile build only proves each header includes what it needs.

## Service headers

| Header pair | Proto service | RPCs at the pin |
|---|---|---:|
| `agc_key.h` / `agc_key_types.h` | KeyManagementService | 12 |
| `agc_crypto.h` / `agc_crypto_types.h` | CryptoService | 13 |
| `agc_stream.h` / `agc_stream_types.h` | StreamingCryptoService | 50 |
| `agc_establish.h` / `agc_establish_types.h` | KeyEstablishmentService | 6 |
| `agc_policy.h` / `agc_policy_types.h` | CryptoPolicyService | 8 |
| `agc_discovery.h` / `agc_discovery_types.h` | AlgorithmDiscoveryService | 3 |
| `agc_provider.h` / `agc_provider_types.h` | ProviderService | 8 |

Counts are the ones tier1b asserts (`citius-c-api/conformance/tier1b_surface.py:39`).
Some header banners still state older counts; see findings.

## Build products

The only CMake target is the INTERFACE library `agc_headers` (alias `agc::headers`).
Install copies `include/agc/*.h` and a cflags-only `agc-headers.pc`
(`citius-c-api/CMakeLists.txt:30`, `:37`, `citius-c-api/cmake/agc-headers.pc.in:7`).
The project version is read from `AGC_API_VERSION_*` in `agc_abi.h` (`citius-c-api/CMakeLists.txt:8`).
Applications normally get headers from the implementation's install (`citius-c-api/README.md:54`).

## Generated and pinned inputs

```
api/proto@7da2c0e --refresh_descriptor.sh (buf)--> conformance/api_descriptor.binpb
api_descriptor.binpb + LOCAL_ERROR_CODES --gen_agc_types.py--> include/agc/agc_types.h, conformance/manifest.json
```

Both steps are manual. Neither runs during `cmake --build`
(`citius-c-api/tools/refresh_descriptor.sh:5`, `citius-c-api/tools/gen_agc_types.py:20`).
`rpc_manifest.yaml`, `DIVERGENCES.yaml` and the oneof `TAG_REGISTRY` are hand-maintained and
checked by the conformance scripts.

## Boundary-pattern mapping

Shared reference: `citius-server/Boundary-Patterns/Boundary (HashiCorp)/Overview design patterns.md:3`.
Only the ABI-visible parts apply; Go depguard rules do not.

| Pattern | Use in the C contract | Evidence |
|---|---|---|
| Ports/adapters | The headers are the port; citius-rust is the adapter. No provider SPI header | `citius-c-api/README.md:8` |
| Functional options | Versioned request structs with AGC_INIT; no option callbacks | `citius-c-api/include/agc/agc_abi.h:68` |
| Structured errors | Flat `agc_rc` plus a thread-local detail record with domain, reason and failed check | `citius-c-api/include/agc/agc_core.h:204`, `:219` |
| Storage/domain wrapper | Records are caller-owned snapshots; the key never leaves the key store behind `agc_ctx` | `citius-c-api/include/agc/agc_key_types.h:16` |
| Per-request factories | One context binds policy, catalog and providers; no per-request factory in the ABI | `citius-c-api/include/agc/agc_core.h:74` |
| Audit | `agc_session_id` and `reason` strings aid correlation; no audit API | `citius-c-api/include/agc/agc_stream.h:311` |

Do not translate Go-only golden rules into claims of C enforcement.
Reuse language-independent golden IDs (no dropped inputs, secret logging, negative controls,
test integrity, comment hygiene) where they apply.
