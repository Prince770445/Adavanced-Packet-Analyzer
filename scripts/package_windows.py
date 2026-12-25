#!/usr/bin/env python3
"""Creates a self-contained Windows distribution of Advanced Packet Analyzer.

    python scripts/package_windows.py --build build/mingw-release --out dist [--zip]

Steps:
 1. copies packet_analyzer.exe / packet_analyzer_gui.exe,
 2. runs windeployqt for the Qt plugins (platforms, styles, imageformats, iconengines; no network modules),
 3. resolves every DLL dependency transitively by reading the PE import tables
    and copies the required MSYS2/UCRT64 DLLs next to the executables,
 4. copies config/, samples/, docs/, README, LICENSE and third-party licences,
 5. verifies that the CLI starts with a minimal PATH (no MSYS2 on PATH).
Only the Python standard library is used.
"""
from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import zipfile

SYSTEM_DLL_PREFIXES = ("api-ms-", "ext-ms-")
SYSTEM_DLLS = {
    "kernel32.dll", "user32.dll", "gdi32.dll", "advapi32.dll", "shell32.dll", "ole32.dll", "oleaut32.dll", "ws2_32.dll", "msvcrt.dll",
    "ucrtbase.dll", "ntdll.dll", "comdlg32.dll", "winmm.dll", "imm32.dll", "version.dll", "dwmapi.dll", "uxtheme.dll", "shlwapi.dll",
    "netapi32.dll", "userenv.dll", "wtsapi32.dll", "setupapi.dll", "winspool.drv", "comctl32.dll", "crypt32.dll", "bcrypt.dll",
    "mpr.dll", "secur32.dll", "d3d11.dll", "dxgi.dll", "d3d9.dll", "opengl32.dll", "glu32.dll", "dxva2.dll", "d2d1.dll", "dwrite.dll",
    "authz.dll", "iphlpapi.dll", "dnsapi.dll", "psapi.dll", "rpcrt4.dll", "shcore.dll", "msimg32.dll", "ncrypt.dll", "wininet.dll",
    "powrprof.dll", "propsys.dll", "cfgmgr32.dll", "d3dcompiler_47.dll", "wlanapi.dll", "winhttp.dll", "cryptui.dll", "synchronization.dll",
    "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "bcryptprimitives.dll", "kernelbase.dll", "windowscodecs.dll", "oleacc.dll",
    "wpcap.dll", "packet.dll",
}


def pe_imports(path: str) -> list[str]:
    """Returns the DLL names imported by a PE file (import directory only)."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] != b"MZ":
        return []
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        return []
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dd_offset = opt + (0x70 if magic == 0x20B else 0x60)
    import_rva, import_size = struct.unpack_from("<II", data, dd_offset + 8)
    sections = []
    sec = opt + opt_size
    for i in range(nsec):
        s = data[sec + 40 * i:sec + 40 * (i + 1)]
        vsize, vaddr, rsize, raw = struct.unpack_from("<IIII", s, 8)
        sections.append((vaddr, max(vsize, rsize), raw))

    def rva_to_off(rva):
        for vaddr, size, raw in sections:
            if vaddr <= rva < vaddr + size:
                return raw + (rva - vaddr)
        return None

    out = []
    if import_rva == 0:
        return out
    off = rva_to_off(import_rva)
    while off is not None:
        entry = data[off:off + 20]
        if len(entry) < 20 or entry == b"\0" * 20:
            break
        name_rva = struct.unpack_from("<I", entry, 12)[0]
        name_off = rva_to_off(name_rva)
        if name_off is None:
            break
        end = data.index(b"\0", name_off)
        out.append(data[name_off:end].decode("ascii", "replace").lower())
        off += 20
    return out


def resolve_dlls(binaries: list[str], search_dirs: list[str]) -> dict[str, str]:
    needed: dict[str, str] = {}
    queue = list(binaries)
    seen = set()
    while queue:
        path = queue.pop()
        if path in seen:
            continue
        seen.add(path)
        for dll in pe_imports(path):
            if dll in SYSTEM_DLLS or dll.startswith(SYSTEM_DLL_PREFIXES) or dll in needed:
                continue
            found = None
            for d in search_dirs:
                candidate = os.path.join(d, dll)
                if os.path.exists(candidate):
                    found = candidate
                    break
            if found:
                needed[dll] = found
                queue.append(found)
            else:
                print(f"  note: {dll} not found in search dirs (assumed system DLL)")
    return needed


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", default="build/mingw-release")
    ap.add_argument("--out", default="dist")
    ap.add_argument("--qt-bin", default="C:/msys64/ucrt64/bin")
    ap.add_argument("--version", default="2.0.0")
    ap.add_argument("--zip", action="store_true")
    args = ap.parse_args()

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    build_bin = os.path.join(root, args.build, "bin")
    name = f"AdvancedPacketAnalyzer-{args.version}-win64"
    target = os.path.join(root, args.out, name)
    if os.path.exists(target):
        shutil.rmtree(target)
    os.makedirs(target)

    binaries = []
    for exe in ("packet_analyzer.exe", "packet_analyzer_gui.exe"):
        src = os.path.join(build_bin, exe)
        if not os.path.exists(src):
            print(f"missing {src} - build the project first")
            return 1
        shutil.copy2(src, target)
        binaries.append(os.path.join(target, exe))
    print(f"copied executables to {target}")

    windeployqt = os.path.join(args.qt_bin, "windeployqt.exe")
    if os.path.exists(windeployqt):
        print("running windeployqt ...")
        # The application has no network code: Qt6Network and the plugins that need it (network information,
        # TLS backends, the TUIO touch plugin) are excluded, which also keeps glib/gio out of the package.
        # The offscreen platform plugin (126 KB) is added so `packet_analyzer_gui --self-test` runs headless from the package.
        subprocess.run([windeployqt, "--no-translations", "--no-opengl-sw", "--no-system-d3d-compiler", "--no-compiler-runtime",
                        "--no-network", "--skip-plugin-types", "generic,networkinformation,tls", "--include-plugins", "qoffscreen",
                        os.path.join(target, "packet_analyzer_gui.exe")], check=True, cwd=target)
    else:
        print("windeployqt not found - Qt plugins must be copied manually")

    # Resolve DLLs transitively (executables + plugins copied by windeployqt).
    scan = list(binaries)
    for dirpath, _, files in os.walk(target):
        for f in files:
            if f.lower().endswith(".dll"):
                scan.append(os.path.join(dirpath, f))
    needed = resolve_dlls(scan, [args.qt_bin])
    for dll, src in sorted(needed.items()):
        dst = os.path.join(target, dll)
        if not os.path.exists(dst):
            shutil.copy2(src, dst)
    print(f"copied {len(needed)} runtime DLLs")

    for d in ("config", "samples", "docs"):
        shutil.copytree(os.path.join(root, d), os.path.join(target, d), ignore=shutil.ignore_patterns("__pycache__"))
    for f in ("README.md", "LICENSE"):
        shutil.copy2(os.path.join(root, f), target)
    tp = os.path.join(target, "third_party_licenses")
    os.makedirs(tp)
    shutil.copy2(os.path.join(root, "third_party", "nlohmann", "LICENSE.MIT"), os.path.join(tp, "nlohmann_json-LICENSE.MIT"))
    shutil.copy2(os.path.join(root, "third_party", "doctest", "LICENSE.txt"), os.path.join(tp, "doctest-LICENSE.txt"))
    with open(os.path.join(tp, "README.txt"), "w") as f:
        f.write("Third-party components shipped with this distribution:\n"
                "- Qt 6 (Widgets, Charts) - LGPL v3, dynamically linked. Source: https://www.qt.io/ ; the Qt DLLs may be replaced by compatible versions.\n"
                "- nlohmann/json - MIT (header only, compiled in).\n"
                "- doctest - MIT (tests only, not shipped in the binaries).\n"
                "- MinGW-w64 / UCRT runtime libraries (libstdc++, libgcc, libwinpthread) - GPL with runtime exception / MIT (Qt dependencies).\n"
                "- Dependencies of the MSYS2 Qt build, each under its own licence:\n"
                "    ICU (Unicode licence), zlib (zlib), zstd (BSD), bzip2 (BSD-style), brotli (MIT), pcre2 (BSD), freetype (FTL/GPLv2),\n"
                "    harfbuzz (MIT), graphite2 (LGPL 2.1+), libpng (PNG licence), libjpeg (IJG), double-conversion (BSD), libb2 (CC0),\n"
                "    md4c (MIT), GLib (LGPL 2.1+), libiconv and libintl/gettext (LGPL 2.1+).\n"
                "  All LGPL components are separate DLLs and may be replaced by compatible versions; sources are available from\n"
                "  the MSYS2 project (https://packages.msys2.org) for the package versions shipped here.\n"
                "Live capture uses the Npcap/libpcap API loaded at run time; Npcap itself is not distributed with this package.\n")
    with open(os.path.join(target, "RUN_ME_FIRST.txt"), "w") as f:
        f.write("Advanced Packet Analyzer %s (Windows x64)\n\n"
                "packet_analyzer_gui.exe     graphical application (double-click)\n"
                "packet_analyzer.exe         command line: packet_analyzer.exe analyze samples\\basic_dpi.pcap\n"
                "config\\app_signatures.json  application signatures (editable)\n"
                "config\\example_rules.json   example filtering rules\n"
                "docs\\                       documentation (USER_GUIDE.md, DEMO_GUIDE.md, ...)\n\n"
                "Live capture needs Npcap (https://npcap.com); offline analysis works without it.\n" % args.version)

    # Smoke test with a minimal PATH: nothing from MSYS2 may be required.
    env = {"PATH": os.environ.get("SystemRoot", r"C:\Windows") + r"\System32", "SystemRoot": os.environ.get("SystemRoot", r"C:\Windows"), "TEMP": os.environ.get("TEMP", "."), "TMP": os.environ.get("TMP", ".")}
    r = subprocess.run([os.path.join(target, "packet_analyzer.exe"), "analyze", os.path.join(target, "samples", "basic_dpi.pcap"), "-q"], capture_output=True, text=True, env=env)
    ok = r.returncode == 0 and "Packets:          311" in r.stdout
    print("CLI smoke test with minimal PATH:", "ok" if ok else f"FAILED (exit {r.returncode})\n{r.stderr[-500:]}")
    env["QT_QPA_PLATFORM"] = "offscreen"
    g = subprocess.run([os.path.join(target, "packet_analyzer_gui.exe"), "--self-test", os.path.join(root, args.build, "dist-selftest"), os.path.join(target, "samples", "basic_dpi.pcap")], capture_output=True, text=True, env=env, timeout=120)
    gok = g.returncode == 0
    print("GUI smoke test with minimal PATH:", "ok" if gok else f"FAILED (exit {g.returncode})\n{g.stderr[-800:]}")
    if not (ok and gok):
        return 1

    if args.zip:
        zpath = os.path.join(root, args.out, name + ".zip")
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
            for dirpath, _, files in os.walk(target):
                for f in files:
                    full = os.path.join(dirpath, f)
                    zf.write(full, os.path.relpath(full, os.path.join(root, args.out)))
        print(f"zip written: {zpath} ({os.path.getsize(zpath) / 1e6:.1f} MB)")
    total = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(target) for f in fs)
    print(f"distribution size: {total / 1e6:.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
