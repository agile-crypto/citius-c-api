# ABI, storage, ownership and mapping contracts

Snapshot: `citius-c-api` `528f950`. Evidence paths are workspace-relative.
These are header contracts. No code in this repository implements or tests them at runtime.

## Version and binary compatibility

- `AGC_API_VERSION_*` is 1.0.0 and `AGC_API_VERSION_STRING` is `"1.0"`, the OperationMetadata
  `api_version` (`citius-c-api/include/agc/agc_abi.h:44`, `:49`). CMake reads the same macros
  (`citius-c-api/CMakeLists.txt:8`). No SONAME or symbol versioning exists here; that is the
  implementation's library.
- AGC_API is `visibility("default")`, or dllexport/dllimport on Windows with AGC_BUILDING_DLL/AGC_STATIC
  (`citius-c-api/include/agc/agc_abi.h:53`, `:60`).
- Every generated and hand-written enum uses AGC_ENUM32, a `_FORCE32 = 0x7fffffff` sentinel, so its
  width is int32 even with `-fshort-enums` (`citius-c-api/include/agc/agc_abi.h:66`).
- Every struct passed by pointer starts with `size_t struct_size`. A smaller (older) caller struct
  gets defaults for the tail. A larger (newer) one is accepted only if the unknown tail is all zero,
  else AGC_ERR_ABI_MISMATCH. Minor versions append only to structs not embedded in another
  (`citius-c-api/include/agc/agc_abi.h:68`, `:75`, `:80`).
- AGC_FIELD_FITS uses `offsetof`, so it is portable C; the library checks it before writing any
  output field (`citius-c-api/include/agc/agc_abi.h:94`). `struct_size` cannot see a change inside a
  union that keeps `sizeof`; existing union arms are never modified (`citius-c-api/docs/agc_crypto.md:80`).
- `agc_algorithm_params` is embedded by value in `agc_template_info`; growing it needs a new major
  version (`citius-c-api/docs/C_API_MAPPING.md:86`).
- The headers compile as C99, C11 and C++11 without extensions; Windows was not exercised.

## Data path: caller-allocated

Rules are in `docs/agc_crypto.md`; the headers are the source of truth (`citius-c-api/docs/agc_crypto.md:7`).

- Every request, response, output region and decoded metadata struct is caller memory.
  The library never allocates, retains or frees anything the caller sees; there is no `_free` on the
  data path (`citius-c-api/docs/agc_crypto.md:13`).
- Shape: `agc_rc agc_<op>(agc_ctx *, const agc_<op>_request *, agc_<op>_response *)`
  (`citius-c-api/include/agc/agc_crypto.h:10`).
- Records (`agc_key_info`, `agc_template_info`, `agc_policy_summary`, `agc_provider_info`, ...) are
  descriptive only. Their strings, bytes, maps and arrays point into the `storage` region of the
  enclosing response, which also has `storage_used` (`citius-c-api/include/agc/agc_key_types.h:25`,
  `citius-c-api/docs/agc_crypto.md:38`).
- Responses hold no library-owned strings: a string echoes the request's pointer, lives in
  `storage`, or is a fixed array (`citius-c-api/docs/agc_crypto.md:154`).
- Request slices are borrowed only for the call (`citius-c-api/docs/agc_crypto.md:165`).
  Context config strings are copied by `agc_ctx_open` (`citius-c-api/include/agc/agc_core.h:175`).

## Size queries

- Any output `agc_buf` with `data == NULL`, or too small, returns AGC_ERR_BUFFER_TOO_SMALL with
  every `*_len` field set, before provider work or randomness; one retry suffices
  (`citius-c-api/include/agc/agc_crypto_types.h:11`).
- `storage` follows the same rule via `storage_used`. Read-only calls report the exact size.
  Create, rotate, transform, update_policy, migrate, import and export return an upper bound and do
  not perform the operation (`citius-c-api/include/agc/agc_key_types.h:34`).
- Exceptions: GenerateRandom writes exactly `num_bytes` (DV-02, `citius-c-api/include/agc/agc_crypto.h:99`).
  Decrypt and verify may pass a NULL metadata output to opt out (`citius-c-api/include/agc/agc_crypto.h:42`).
- `agc_metadata_storage_len` and `agc_metadata_max_encoded_len` size metadata without a failing call
  (`citius-c-api/include/agc/agc_metadata.h:213`, `:226`).

## Library-owned handles

| Handle | Created by | Released by | Evidence |
|---|---|---|---|
| `agc_ctx` | `agc_ctx_open`, `agc_ctx_reinit_after_fork` | `agc_ctx_close` (NULL-safe; invalidates derived handles) | `citius-c-api/include/agc/agc_core.h:184`, `:189`, `:195` |
| `agc_session` | Streaming Init calls, `agc_session_attach` | `agc_session_free` (cancels if still open) | `citius-c-api/include/agc/agc_core.h:294`, `:298`, `:302` |
| `agc_*_iter` (5 kinds) | `agc_list_*` | `agc_*_iter_free` | `citius-c-api/include/agc/agc_core.h:96`, `citius-c-api/include/agc/agc_key.h:58`, `:66` |

A function handing out a handle through `out_*` sets it to NULL first
(`citius-c-api/include/agc/agc_core.h:25`). Free sessions and iterators before closing their context.
`agc_cancel_operation` ends an operation by id, but the creator still owns and frees the handle
(`citius-c-api/include/agc/agc_stream.h:311`).

## Return values and detail

`agc_rc` is int32_t. AGC_OK is 0 and nothing else is success (`citius-c-api/include/agc/agc_core.h:13`).
Local codes are -1..-15 today, room to -99; wire codes are `-(1000 + CryptoErrorCode)`, so
`wire = -rc - 1000` (`citius-c-api/tools/gen_agc_types.py:41`, `:206`).
The generator emits 42 enums, 15 local codes and 30 CryptoErrorCode values (regenerated manifest).
`agc_last_error` fills a per-thread detail record whose strings stay valid until the next failing call
on that thread (`citius-c-api/include/agc/agc_core.h:204`, `:219`).
Special cases: iterator end is AGC_ERR_ITERATOR_EXHAUSTED (`citius-c-api/include/agc/agc_key.h:63`);
EvaluatePolicy denial is AGC_OK with `allowed == 0` (`citius-c-api/include/agc/agc_policy.h:93`);
a declined SeedRandom is AGC_OK with `success == 0` (`citius-c-api/include/agc/agc_crypto.h:108`, DV-03).

## Presence and tags

UNSET=0, FALSE=1, TRUE=2, so a zeroed struct means no opinion (`citius-c-api/include/agc/agc_abi.h:113`).
`agc_optional_slice` separates absent from present-empty, e.g. KDF salts (`citius-c-api/include/agc/agc_abi.h:140`).
`agc_timestamp` carries its own `present` flag (`citius-c-api/include/agc/agc_abi.h:196`).
Map lists reject duplicate keys (`citius-c-api/include/agc/agc_abi.h:166`).
Scope, custom-parameter and ProviderOutput tags are proto field numbers checked by tier1c;
encrypt/sign/MAC/wrap/KDF parameter tags are independent because the field numbers differ per message
(`citius-c-api/include/agc/agc_params.h:12`, `:20`, `citius-c-api/conformance/tier1c_oneof_tags.py:31`).
NONE (0) means the oneof is unset and is rejected where the proto requires it
(`citius-c-api/include/agc/agc_scope.h:172`, `citius-c-api/include/agc/agc_core.h:263`).

## Metadata

Every keyed operation returns OperationMetadata ENCODED in the request's `metadata_encoding`,
encoding byte first, plus `key_version` as a scalar (`citius-c-api/include/agc/agc_crypto_types.h:22`, DV-16).
Encodings: PROTOBUF (the proto message) and WIRE_V1 (fixed layout) (`citius-c-api/include/agc/agc_metadata.h:39`).
Consumers pass the stored bytes back unchanged. `agc_metadata_decode` fills a caller-allocated struct and
rejects a non-canonical protobuf form or an unnamed kind (`citius-c-api/include/agc/agc_metadata.h:169`, `:196`).
WIRE_V1 cannot encode `digest_hash` (DV-15). The envelope is `encoding ‖ len u16 BE ‖ body ‖ ciphertext`
and is not authenticated (`citius-c-api/docs/agc_crypto.md:220`).
`conformance/golden/operation_metadata_vectors.json` is for implementations; no test here reads it.

## Pin, mapping and divergence

Pin: `agile-crypto/api@7da2c0e9cff65827f23b51266238e7f4c65a9a76`, pinned 2026-11-24, 35 files
(`citius-c-api/conformance/DESCRIPTOR_PROVENANCE.md:4`, `:18`, `:22`).
It is v0.3.0 plus VerifyWithPublicKey and ListAllowedAlgorithms (`:31`).
The previous pin was citius-server `476f9dd` (`:37`).
`api/proto` on main is commit `7da2c0e` too: 100 `rpc` lines across the seven service files.

| Divergence | Meaning | Evidence |
|---|---|---|
| DV-01 | Invalid verification returns non-OK plus `valid = 0` | `citius-c-api/conformance/DIVERGENCES.yaml:24` |
| DV-02/03 | Known-size random output; seed can be declined successfully | `citius-c-api/conformance/DIVERGENCES.yaml:51`, `:64` |
| DV-05/06/07 | success/message → rc, operation_id → session, paging → iterators | `citius-c-api/conformance/DIVERGENCES.yaml:82`, `:94`, `:108` |
| DV-08/09 | Security guarantees via template; one migration report record | `citius-c-api/conformance/DIVERGENCES.yaml:129`, `:144` |
| DV-10 | Local ceilings for Xof and batch policy evaluation (RFC-07) | `citius-c-api/conformance/DIVERGENCES.yaml:155` |
| DV-15/16 | WIRE_V1 lacks digest_hash; metadata travels as encoded bytes | `citius-c-api/conformance/DIVERGENCES.yaml:185`, `:201` |

DV-04, DV-11, DV-12, DV-13 and DV-14 are withdrawn and their ids are not reused
(`citius-c-api/conformance/DIVERGENCES.yaml:79`, `:172`). `rpc_manifest.yaml` maps each RPC to a header
and function, with `non_rpc_ctx_helpers` for ctx-taking helpers (`citius-c-api/conformance/rpc_manifest.yaml:21`, `:154`).
Open proto RFCs are RFC-07, -11, -12 and -15; accepted ones were promoted (`citius-c-api/docs/PROTO_RFCS.md:10`).
