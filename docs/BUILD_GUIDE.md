# Build guide

## Requirements

| Component | Minimum | Notes |
|---|---|---|
| CMake | 3.21 (presets need 3.25) | |
| Generator | Ninja (recommended) or Visual Studio 2022 | |
| Compiler | GCC 11+, Clang 14+, MSVC 19.30+ (VS 2022) | C++20 |
| Qt | 6.5+ (Widgets, Charts) | only for the GUI; auto-disabled when not found |
| Python | 3.8+ | tests, fixture generator, packaging (standard library only) |
| Npcap / libpcap | optional, **run time only** | live capture; never needed to build or to analyse files |

Vendored: `third_party/nlohmann/json.hpp` (MIT), `third_party/doctest/doctest.h` (MIT). No package manager is required.

## Presets

```
cmake --preset <name>
cmake --build --preset <name>
ctest --preset <name>
```

| Preset | Platform | Notes |
|---|---|---|
| `mingw-release`, `mingw-debug` | Windows, MSYS2 UCRT64 GCC | the configuration used for the shipped package; `CMAKE_PREFIX_PATH=C:/msys64/ucrt64` |
| `msvc-release`, `msvc-debug` | Windows, Visual Studio 2022 | run from a "x64 Native Tools" prompt; set `CMAKE_PREFIX_PATH` to your Qt installation for the GUI |
| `linux-release` | GCC/Clang | `apt install build-essential cmake ninja-build qt6-base-dev qt6-charts-dev` |
| `linux-debug-asan` | GCC/Clang | AddressSanitizer + UBSan |
| `macos-release` | Apple Clang | `brew install cmake ninja qt` |

Build directories are created under `build/<preset>/`; executables land in `build/<preset>/bin/`.

## Options

| Option | Default | Meaning |
|---|---|---|
| `APA_BUILD_CLI` | ON | `packet_analyzer` |
| `APA_BUILD_GUI` | ON | `packet_analyzer_gui` (needs Qt6 Widgets + Charts) |
| `APA_BUILD_TESTS` | ON | doctest unit tests, CLI integration, regression goldens, fuzz smoke, GUI smoke |
| `APA_BUILD_FUZZERS` | ON | `apa_fuzz_parsers` |
| `APA_BUILD_BENCHMARKS` | ON | `apa_bench` |
| `APA_WARNINGS_AS_ERRORS` | OFF | `-Werror` / `/WX` (the code base builds cleanly with it) |
| `APA_ENABLE_SANITIZERS` | OFF | ASan/UBSan (GCC/Clang on Linux/macOS, MSVC ASan); ignored by MinGW |
| `APA_STATIC_RUNTIME` | ON | MinGW: link libstdc++/libgcc/winpthread statically so the executables run without MSYS2 |
| `APA_DEBUG_CONTAINERS` | ON | `_GLIBCXX_ASSERTIONS` in Debug builds (bounds-checked containers) |
| `APA_LIBFUZZER` | OFF | build the fuzz harness with libFuzzer (clang) |

Example without presets:

```
cmake -S . -B build/custom -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=C:/msys64/ucrt64
cmake --build build/custom
```

## Tests

```
ctest --preset mingw-release --output-on-failure
```

Individual pieces: `build/<preset>/bin/apa_tests` (doctest; `--test-case="*TLS*"` filters),
`python tests/integration/run_cli_tests.py <exe> tests/fixtures build/out`,
`python tests/regression/check_goldens.py <exe> tests/fixtures tests/regression/expected.json [--update]`,
`build/<preset>/bin/apa_fuzz_parsers 1000000 tests/fixtures 42`,
`build/<preset>/bin/packet_analyzer_gui --self-test out-dir samples/basic_dpi.pcap`.
Fixtures are regenerated with `python scripts/generate_test_pcap.py tests/fixtures --samples samples` (deterministic, seed 20240101). See `TESTING.md`.

## Benchmarks

```
python scripts/generate_test_pcap.py --bench build/bench/bench_1m.pcap --packets 1000000
build/<preset>/bin/apa_bench build/bench/bench_1m.pcap --threads 1,2,4,8 --repeat 3 --csv results.csv
```

## Packaging (Windows)

```
python scripts/package_windows.py --build build/mingw-release --out dist --zip
```

Creates `dist/AdvancedPacketAnalyzer-2.0.0-win64/` with both executables, the Qt
plugins (`windeployqt`), every DLL dependency resolved from the PE import
tables, `config/`, `samples/`, `docs/`, licences, and runs both executables with
a minimal `PATH` to prove the package is self-contained (the GUI check runs
`packet_analyzer_gui.exe --self-test`, which is headless: it switches to the
bundled offscreen platform plugin by itself). Qt's network module and plugins
are deliberately not deployed - the application has no network code. The
resulting folder is ≈95 MB (≈38 MB zipped), most of it Qt and ICU data. The
Linux/macOS equivalent is `cmake --install build/<preset> --prefix <dir>`.

## Troubleshooting

* **`Qt6 Widgets/Charts not found - GUI target disabled`**: set `CMAKE_PREFIX_PATH` to the Qt prefix (e.g. `C:/msys64/ucrt64`, `C:/Qt/6.7.0/msvc2022_64`). The CLI, tests and benchmarks still build.
* **MinGW link error about `winpthread`**: use the UCRT64 or MINGW64 environment of MSYS2 (`pacman -S mingw-w64-ucrt-x86_64-gcc`). The obsolete MinGW.org GCC 6.3 in `C:\MinGW` is not supported.
* **`ctest` finds no tests**: configure with `-DAPA_BUILD_TESTS=ON` (default) and run `ctest` inside the build directory or with `--test-dir`.
* **GUI starts but the window is blank in a VM**: set `QT_QPA_PLATFORM=windows:nodirectwrite` or `QT_OPENGL=software`; charts use raster rendering and do not need a GPU.
