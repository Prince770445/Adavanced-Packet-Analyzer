# Windows setup - step by step

Two ways to use the project on Windows: run the packaged build (no tools
needed) or build from source.

## A. Run the packaged build (5 minutes)

1. Unzip `AdvancedPacketAnalyzer-2.0.1-win64.zip` anywhere (e.g. `C:\Tools\apa`).
2. Double-click `packet_analyzer_gui.exe` → **File → Open capture** → choose `samples\basic_dpi.pcap`.
3. Command line: open *Windows Terminal* or *cmd* in that folder:
   ```
   packet_analyzer.exe analyze samples\basic_dpi.pcap
   packet_analyzer.exe filter samples\basic_dpi.pcap filtered.pcap --rules config\example_rules.json
   packet_analyzer.exe report samples\basic_dpi.pcap --html report.html
   ```
4. Live capture (optional): install **Npcap** from https://npcap.com (administrator rights, default options). Restart the GUI → Settings → *Refresh interfaces* → select your Wi-Fi/Ethernet adapter → **Live capture → Start**. Only capture on networks you are authorised to monitor.

No installation, registry change or firewall change is performed; settings are stored in `%APPDATA%\AdvancedPacketAnalyzer\packet_analyzer.ini`.

## B. Build from source with MSYS2 (recommended, free, ~15 minutes)

1. Install MSYS2 from https://www.msys2.org (default location `C:\msys64`).
2. Open **"MSYS2 UCRT64"** from the Start menu and install the toolchain:
   ```
   pacman -Syu
   pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja \
                      mingw-w64-ucrt-x86_64-qt6-base mingw-w64-ucrt-x86_64-qt6-charts mingw-w64-ucrt-x86_64-qt6-tools mingw-w64-ucrt-x86_64-qt6-svg
   ```
   (≈ 0.9 GB; Qt is only needed for the GUI.)
3. Install Python 3 from https://www.python.org (tick *Add to PATH*) if not already present.
4. In a *PowerShell* or *cmd* window with `C:\msys64\ucrt64\bin` on the `PATH`:
   ```
   set PATH=C:\msys64\ucrt64\bin;%PATH%
   cd Advanced-Packet-Analyzer
   cmake --preset mingw-release
   cmake --build --preset mingw-release
   ctest --preset mingw-release --output-on-failure
   ```
5. Run:
   ```
   build\mingw-release\bin\packet_analyzer.exe analyze samples\basic_dpi.pcap
   build\mingw-release\bin\packet_analyzer_gui.exe
   ```
   The GUI needs the Qt DLLs on the `PATH` when run from the build tree (step 4 sets it). To obtain a self-contained folder run
   `python scripts\package_windows.py --build build\mingw-release --out dist --zip`.

## C. Build with Visual Studio 2022

1. Install *Visual Studio 2022 Community* with the **Desktop development with C++** workload (includes CMake and Ninja).
2. For the GUI install Qt 6 (MSVC 2022 64-bit kit, Widgets + Charts) with the Qt online installer and note its prefix, e.g. `C:\Qt\6.7.2\msvc2022_64`.
3. Open **"x64 Native Tools Command Prompt for VS 2022"**:
   ```
   cd Advanced-Packet-Analyzer
   cmake --preset msvc-release -DCMAKE_PREFIX_PATH=C:/Qt/6.7.2/msvc2022_64
   cmake --build --preset msvc-release
   ctest --preset msvc-release --output-on-failure
   ```
4. `windeployqt build\msvc-release\bin\packet_analyzer_gui.exe` copies the Qt runtime next to the executable.

## D. Checking the build

```
packet_analyzer.exe version                       → Advanced Packet Analyzer 2.0.1
packet_analyzer.exe analyze samples\basic_dpi.pcap → 311 packets, 35 flows, 18 applications
packet_analyzer.exe interfaces                     → lists adapters, or explains that Npcap is missing
```

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `The code execution cannot proceed because Qt6Widgets.dll was not found` | running the GUI from the build tree without `C:\msys64\ucrt64\bin` on `PATH`; use the packaged folder or set the PATH |
| `cmake: command not found` | open the *UCRT64* shell or add `C:\msys64\ucrt64\bin` to PATH |
| `Live capture library not available` | Npcap is not installed; offline analysis is unaffected |
| `cannot activate capture ... administrator rights` | Npcap was installed with *restrict to administrators*; run as administrator or reinstall Npcap without that option |
| Antivirus quarantines `packet_analyzer_gui.exe` | unsigned MinGW build; add an exclusion or build from source |
