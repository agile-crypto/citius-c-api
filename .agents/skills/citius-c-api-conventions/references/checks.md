# Build, tests and conformance checks

Paths are workspace-relative.

## What is mechanically configured

There is no `.github/`, CI workflow, Makefile, pre-commit config, git hook, clang-tidy, sanitizer
option or coverage gate in this repository. Every check below runs only when someone runs CTest.
Comments that mention "CI" (for example `citius-c-api/conformance/tier4_abi_baseline.sh`) describe intent, not a pipeline.

| Configuration | Value / behaviour | Evidence |
|---|---|---|
| Minimum CMake | Set by `cmake_minimum_required` | `citius-c-api/CMakeLists.txt` |
| Project | `agc_headers`, version from `agc_abi.h`, language C; CXX enabled only if found | `citius-c-api/CMakeLists.txt` |
| Target | INTERFACE `agc_headers` / `agc::headers`; no library is compiled | `citius-c-api/CMakeLists.txt` (`agc_headers`) |
| AGC_BUILD_TESTS | ON; adds `tests/` | `citius-c-api/CMakeLists.txt` (`agc`) |
| AGC_ABI_LIB | Cache path to an implementation's `.so` for tier4; empty by default | `citius-c-api/tests/CMakeLists.txt` (`NAME`) |
| Warnings | `-Wall -Wextra -Wpedantic -Werror` on every test and header object | `citius-c-api/tests/CMakeLists.txt` |
| Standards | C99 and C11 with C_EXTENSIONS OFF; C++11 with CXX_EXTENSIONS OFF | `citius-c-api/tests/CMakeLists.txt` (`headers_c`) |
| Install | Headers to `include/agc`, `agc-headers.pc` to `lib*/pkgconfig` | `citius-c-api/CMakeLists.txt` (`agc`) |

`AGC_BUILD_EXAMPLES`, `AGC_ENABLE_PROPOSED_EXTENSIONS` (as a CMake option) and the whitebox
static library no longer exist.

## Running the checks

From the repository root (`citius-c-api/README.md` (§ Checking the headers)):

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Prerequisites: CMake at the minimum in `CMakeLists.txt`, a C compiler, optionally a C++ compiler, and Python 3 with
`pip install protobuf pyyaml` (`citius-c-api/README.md` (§ Checking the headers)).
When this skill was checked, no C++ compiler was present, so the C++11 standalone compile was not exercised.
`cmake --install build --prefix <dir>` installs the headers (`citius-c-api/README.md` (§ Checking the headers)).

## What the build and tests check

| Check | Kind | What it does | Evidence |
|---|---|---|---|
| Standalone headers | build | Writes one `.c`/`.cpp` per header, compiles it as C99, C11 and C++11; `agc_ext.h` gets the extension macro | `citius-c-api/tests/CMakeLists.txt` (`headers_c`) |
| `test_abi_c99/c11` | test | AGC_INIT, AGC_FIELD_FITS, tribool, slices, kv lists, timestamps | `citius-c-api/tests/test_abi.c` (`main`) |
| `test_scope_params_c99/c11` | test | Scope spec and operation-parameter unions | `citius-c-api/tests/test_scope_params.c` (`main`) |
| `tier1_vocabulary` | test | Every proto enum value ↔ C enumerator; error codes are `-(1000+wire)` | `citius-c-api/conformance/tier1_vocabulary.py` |
| `tier1b_surface` | test | RPC total and per-service counts match the pin; manifest → AGC_API declaration; reverse scan of ctx-first functions | `citius-c-api/conformance/tier1b_surface.py` |
| `tier1c_fields` | test | Each top-level request/response field name (one hop into nested messages) appears as a token in its header, minus declared drops | `citius-c-api/conformance/tier1c_fields.py` |
| `tier1c_oneof_tags` | test | The field-number tag maps in `TAG_REGISTRY` match the pin | `citius-c-api/conformance/tier1c_oneof_tags.py` |
| `tier4_abi` | test | `abidiff` against `conformance/abi-baseline.xml`; exits 0 when it cannot run | `citius-c-api/conformance/tier4_abi_baseline.sh` |

`ctest -N` lists the registered entries. tier1b and tier1c print what they compared; tier4 prints
"abidw (libabigail) not installed -- skipping" when it cannot run.
Each C test is a plain `main` whose assertion macros call `exit(1)`
(`citius-c-api/tests/helpers/test_helpers.h` (`AGC_ASSERT`)).

## Limits

- The four Python checks are registered only if `import google.protobuf, yaml` succeeds;
  otherwise CMake prints a status line and CTest passes with only the C tests and tier4
  (`citius-c-api/tests/CMakeLists.txt` (`NAME`)).
- tier4 skips without libabigail, without AGC_ABI_LIB or without a baseline. No baseline is
  committed, so it is never a gate today. Never run `baseline` just to pass; it writes the file
  (`citius-c-api/conformance/tier4_abi_baseline.sh`).
- tier1b's reverse check only sees `agc_ctx *ctx`-first declarations whose name sits on the AGC_API
  line; session-first functions are only checked forward (`citius-c-api/conformance/tier1b_surface.py`).
- tier1c is a substring/token check: it cannot find invented C-only fields and can be fooled by a type
  name that embeds the field name (`citius-c-api/conformance/tier1c_fields.py`).
- No test reads `conformance/golden/operation_metadata_vectors.json`; implementations use it.
- No test regenerates `agc_types.h`/`manifest.json` and diffs; tier1 reads the header, not the
  manifest (`citius-c-api/conformance/tier1_vocabulary.py`).
- Nothing here runs behaviour, sanitizers, fuzzing, interop or Windows builds.

## Generation and descriptor maintenance

`python3 tools/gen_agc_types.py` rewrites `include/agc/agc_types.h` and `conformance/manifest.json`
in place (`citius-c-api/tools/gen_agc_types.py` (`main`)). It imports
`google.protobuf`. For a read-only check, run it on a `git archive HEAD` copy and diff: when checked,
both files matched, and the manifest SHA-256 equals the provenance value.
`tools/refresh_descriptor.sh /path/to/proto` needs `buf`, accepts an `agile-crypto/api` or a
citius-server `proto/` directory and rewrites `conformance/api_descriptor.binpb`
(`citius-c-api/tools/refresh_descriptor.sh`). It prints the values to put into
`DESCRIPTOR_PROVENANCE.md`; then regenerate and run the Tier 1 suite (`citius-c-api/conformance/DESCRIPTOR_PROVENANCE.md` (§ Bumping the pin; § review what changed (new enum values, new RPCs, ...) before committing)).
Running `tier1_vocabulary.py` imports the generator and can leave `tools/__pycache__/` unless
`PYTHONDONTWRITEBYTECODE=1` is set.
