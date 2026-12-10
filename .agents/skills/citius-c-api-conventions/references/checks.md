# Build, tests and conformance checks

Snapshot: `citius-c-api` `528f950`. Paths are workspace-relative.

## What is mechanically configured

There is no `.github/`, CI workflow, Makefile, pre-commit config, git hook, clang-tidy, sanitizer
option or coverage gate in this repository. Every check below runs only when someone runs CTest.
Comments that mention "CI" (for example `citius-c-api/conformance/tier4_abi_baseline.sh:27`) describe intent, not a pipeline.

| Configuration | Value / behaviour | Evidence |
|---|---|---|
| Minimum CMake | 3.20 | `citius-c-api/CMakeLists.txt:1` |
| Project | `agc_headers`, version from `agc_abi.h`, language C; CXX enabled only if found | `citius-c-api/CMakeLists.txt:8`, `:15`, `:21` |
| Target | INTERFACE `agc_headers` / `agc::headers`; no library is compiled | `citius-c-api/CMakeLists.txt:30` |
| AGC_BUILD_TESTS | ON; adds `tests/` | `citius-c-api/CMakeLists.txt:26`, `:40` |
| AGC_ABI_LIB | Cache path to an implementation's `.so` for tier4; empty by default | `citius-c-api/tests/CMakeLists.txt:69` |
| Warnings | `-Wall -Wextra -Wpedantic -Werror` on every test and header object | `citius-c-api/tests/CMakeLists.txt:5` |
| Standards | C99 and C11 with C_EXTENSIONS OFF; C++11 with CXX_EXTENSIONS OFF | `citius-c-api/tests/CMakeLists.txt:19`, `:28` |
| Install | Headers to `include/agc`, `agc-headers.pc` to `lib*/pkgconfig` | `citius-c-api/CMakeLists.txt:37`, `:38` |

`AGC_BUILD_EXAMPLES`, `AGC_ENABLE_PROPOSED_EXTENSIONS` (as a CMake option) and the whitebox
static library no longer exist.

## Running the checks

From the repository root (`citius-c-api/README.md:37`):

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Prerequisites: CMake 3.20+, a C compiler, optionally a C++ compiler, and Python 3 with
`pip install protobuf pyyaml` (`citius-c-api/README.md:43`).
Passed on 2026-12-10 with CMake 4.5.1, GCC 16.2.1 and Python 3.14.7 (venv). No C++ compiler was
present, so the C++11 standalone compile was not exercised.
`cmake --install build --prefix <dir>` installs the headers (`citius-c-api/README.md:51`).

## What the build and tests check

| Check | Kind | What it does | Evidence |
|---|---|---|---|
| Standalone headers | build | Writes one `.c`/`.cpp` per header, compiles it as C99, C11 and C++11; `agc_ext.h` gets the extension macro | `citius-c-api/tests/CMakeLists.txt:6`, `:11`, `:24` |
| `test_abi_c99/c11` | test | AGC_INIT, AGC_FIELD_FITS, tribool, slices, kv lists, timestamps | `citius-c-api/tests/test_abi.c:9` |
| `test_scope_params_c99/c11` | test | Scope spec and operation-parameter unions | `citius-c-api/tests/test_scope_params.c:7` |
| `tier1_vocabulary` | test | Every proto enum value ↔ C enumerator; error codes are `-(1000+wire)` | `citius-c-api/conformance/tier1_vocabulary.py:10` |
| `tier1b_surface` | test | Exactly 100 RPCs with per-service counts; manifest → AGC_API declaration; reverse scan of ctx-first functions | `citius-c-api/conformance/tier1b_surface.py:39`, `:55` |
| `tier1c_fields` | test | Each top-level request/response field name (one hop into nested messages) appears as a token in its header, minus declared drops | `citius-c-api/conformance/tier1c_fields.py:5`, `:33` |
| `tier1c_oneof_tags` | test | Six registered field-number tag maps match the pin | `citius-c-api/conformance/tier1c_oneof_tags.py:31` |
| `tier4_abi` | test | `abidiff` against `conformance/abi-baseline.xml`; exits 0 when it cannot run | `citius-c-api/conformance/tier4_abi_baseline.sh:35`, `:41`, `:56` |

Total: 9 CTest entries. Observed output: tier1b "100 RPCs across 7 services", tier1c "1190 fields
across 266 request/response messages", tier4 "abidw (libabigail) not installed -- skipping".
Each C test is a plain `main` whose assertion macros call `exit(1)`
(`citius-c-api/tests/helpers/test_helpers.h:14`).

## Limits

- The four Python checks are registered only if `import google.protobuf, yaml` succeeds;
  otherwise CMake prints a status line and CTest passes with 5 entries
  (`citius-c-api/tests/CMakeLists.txt:53`, `:58`, `:63`).
- tier4 skips without libabigail, without AGC_ABI_LIB or without a baseline. No baseline is
  committed, so it is never a gate today. Never run `baseline` just to pass; it writes the file
  (`citius-c-api/conformance/tier4_abi_baseline.sh:13`, `:52`).
- tier1b's reverse check only sees `agc_ctx *ctx`-first declarations whose name sits on the AGC_API
  line; session-first functions are only checked forward (`citius-c-api/conformance/tier1b_surface.py:52`).
- tier1c is a substring/token check: it cannot find invented C-only fields and can be fooled by a type
  name that embeds the field name (`citius-c-api/conformance/tier1c_fields.py:33`, `:41`).
- No test reads `conformance/golden/operation_metadata_vectors.json`; implementations use it.
- No test regenerates `agc_types.h`/`manifest.json` and diffs; tier1 reads the header, not the
  manifest (`citius-c-api/conformance/tier1_vocabulary.py:5`).
- Nothing here runs behaviour, sanitizers, fuzzing, interop or Windows builds.

## Generation and descriptor maintenance

`python3 tools/gen_agc_types.py` rewrites `include/agc/agc_types.h` and `conformance/manifest.json`
in place (`citius-c-api/tools/gen_agc_types.py:20`, `:246`, `:253`). It imports
`google.protobuf`. For a read-only check, run it on a `git archive HEAD` copy and diff: at `528f950`
both files matched, and the manifest SHA-256 equals the provenance value.
`tools/refresh_descriptor.sh /path/to/proto` needs `buf`, accepts an `agile-crypto/api` or a
citius-server `proto/` directory and rewrites `conformance/api_descriptor.binpb`
(`citius-c-api/tools/refresh_descriptor.sh:10`, `:13`, `:37`). It prints the values to put into
`DESCRIPTOR_PROVENANCE.md`; then regenerate and run the Tier 1 suite (`citius-c-api/conformance/DESCRIPTOR_PROVENANCE.md:43`, `:52`).
Running `tier1_vocabulary.py` imports the generator and can leave `tools/__pycache__/` unless
`PYTHONDONTWRITEBYTECODE=1` is set.
