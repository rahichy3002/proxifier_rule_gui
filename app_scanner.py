"""
Ultra-fast Windows installed & running application scanner + background icon extractor.
Uses pure Python (winreg + binary .lnk parser + Win32 Toolhelp32 ctypes) — zero PowerShell
on the hot path, completing a full scan in ~50-150ms, plus instant disk caching (< 5ms).
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import hashlib
import json
import os
import re
import struct
import subprocess
import threading
import winreg
from pathlib import Path
from typing import Any

import logger as app_logger

log = app_logger.get_logger("scanner")


IGNORE_EXE_PATTERNS = (
    "unins",
    "uninst",
    "uninstall",
    "setup",
    "install",
    "updater",
    "update.exe",
    "crashhandler",
    "crashreporter",
    "helper.exe",
    "vcredist",
    "dxsetup",
)

SYSTEM_NOISE_EXES = {
    "svchost.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "sihost.exe",
    "ctfmon.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
    "conhost.exe",
    "dllhost.exe",
    "wmiprvse.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "searchindexer.exe",
    "securityhealthservice.exe",
    "msmpeng.exe",
    "memory compression",
    "system",
    "registry",
    "idle",
    "system idle process",
    "wudfhost.exe",
    "dashost.exe",
    "smartscreen.exe",
    "applicationframehost.exe",
    "lockapp.exe",
    "widgetservice.exe",
    "widgets.exe",
    "phoneexperiencehost.exe",
    "systemsettings.exe",
}

_EXE_ASCII_RE = re.compile(rb"([A-Za-z]:\\[^\x00\r\n\"\*\?<>\|]{2,260}\.exe)", re.IGNORECASE)
_EXE_UTF16_RE = re.compile(
    rb"((?:[A-Za-z]\x00:\x00\\\x00)(?:[^\x00\"\*<>\|]\x00){2,260}\.\x00[eE]\x00[xX]\x00[eE]\x00)"
)


def _clean_exe_path(raw: str | None) -> str | None:
    if not raw:
        return None
    s = raw.strip().strip('"').strip("'")
    if "," in s:
        s = s.split(",", 1)[0].strip().strip('"')
    s = os.path.expandvars(s)
    if s.lower().endswith(".exe") and os.path.isfile(s):
        return os.path.normpath(s)
    m = re.search(r'([A-Za-z]:\\[^"\*\?<>\|]+?\.exe)', s, re.IGNORECASE)
    if m:
        candidate = os.path.normpath(m.group(1))
        if os.path.isfile(candidate):
            return candidate
    return None


def _is_uninstaller_or_noise(exe_name: str, display_name: str = "") -> bool:
    low_exe = exe_name.lower()
    low_name = display_name.lower()
    if low_exe in SYSTEM_NOISE_EXES:
        return True
    for pat in IGNORE_EXE_PATTERNS:
        if pat in low_exe:
            return True
    if "uninstall" in low_name or "remove " in low_name:
        return True
    return False


def _parse_lnk_target_fast(lnk_path: str) -> str | None:
    """
    Pure-Python .lnk binary parser (no COM/PowerShell overhead).
    Reads LinkInfo local base path or embedded UTF-16LE/ASCII .exe path in <0.1ms per file.
    """
    try:
        with open(lnk_path, "rb") as f:
            data = f.read(65536)
    except OSError:
        return None

    if len(data) < 76 or data[:4] != b"\x4c\x00\x00\x00":
        return None

    # Try structured LinkInfo first
    try:
        flags = struct.unpack_from("<I", data, 20)[0]
        pos = 76
        if flags & 0x01:  # HasLinkTargetIDList
            if pos + 2 <= len(data):
                id_list_size = struct.unpack_from("<H", data, pos)[0]
                pos += 2 + id_list_size
        if (flags & 0x02) and pos + 28 <= len(data):  # HasLinkInfo
            li_size, li_hdr_size, li_flags, _, local_base_off, _, common_suffix_off = struct.unpack_from(
                "<IIIIIII", data, pos
            )
            if (li_flags & 0x01) and local_base_off:
                start = pos + local_base_off
                end = data.find(b"\x00", start)
                if end != -1:
                    base = data[start:end].decode("mbcs", errors="ignore")
                    suffix = ""
                    if common_suffix_off:
                        s_start = pos + common_suffix_off
                        s_end = data.find(b"\x00", s_start)
                        if s_end != -1:
                            suffix = data[s_start:s_end].decode("mbcs", errors="ignore")
                    full = os.path.join(base, suffix) if suffix else base
                    cleaned = _clean_exe_path(full)
                    if cleaned:
                        return cleaned
    except Exception:
        pass

    # Fallback: scan UTF-16LE then ASCII .exe paths embedded in the .lnk
    for m in _EXE_UTF16_RE.finditer(data):
        try:
            cand = m.group(1).decode("utf-16le", errors="ignore")
            cleaned = _clean_exe_path(cand)
            if cleaned:
                return cleaned
        except Exception:
            pass

    for m in _EXE_ASCII_RE.finditer(data):
        try:
            cand = m.group(1).decode("mbcs", errors="ignore")
            cleaned = _clean_exe_path(cand)
            if cleaned:
                return cleaned
        except Exception:
            pass

    return None


def _scan_start_menu_fast() -> list[dict[str, Any]]:
    dirs = [
        os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), r"Microsoft\Windows\Start Menu\Programs"),
        os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs"),
        os.path.join(os.environ.get("USERPROFILE", ""), "Desktop"),
    ]
    out: list[dict[str, Any]] = []
    for root_dir in dirs:
        if not root_dir or not os.path.isdir(root_dir):
            continue
        for dirpath, _, filenames in os.walk(root_dir):
            for fname in filenames:
                if not fname.lower().endswith(".lnk"):
                    continue
                lnk_full = os.path.join(dirpath, fname)
                exe_path = _parse_lnk_target_fast(lnk_full)
                if not exe_path:
                    continue
                exe_name = os.path.basename(exe_path)
                display_name = Path(fname).stem.strip() or Path(exe_name).stem
                if _is_uninstaller_or_noise(exe_name, display_name):
                    continue
                out.append({
                    "name": display_name,
                    "exe": exe_name,
                    "path": exe_path,
                    "source": "startmenu",
                    "running": False,
                })
    return out


# Win32 Toolhelp32 structures for ~5ms running process enumeration
class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


_TH32CS_SNAPPROCESS = 0x00000002
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def get_running_processes_fast() -> list[dict[str, Any]]:
    """Enumerate running processes + executable paths via Win32 API in ~10-20ms."""
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

    snap = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        return []

    results: list[dict[str, Any]] = []
    seen_exes: set[str] = set()
    buf = ctypes.create_unicode_buffer(512)

    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if not kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            return []

        while True:
            exe_name = entry.szExeFile
            low_exe = exe_name.lower()
            if exe_name and low_exe.endswith(".exe") and low_exe not in seen_exes and not _is_uninstaller_or_noise(exe_name):
                seen_exes.add(low_exe)
                exe_path = ""
                hproc = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, entry.th32ProcessID)
                if hproc:
                    try:
                        size = wintypes.DWORD(len(buf))
                        if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
                            exe_path = buf.value
                    finally:
                        kernel32.CloseHandle(hproc)

                results.append({
                    "name": Path(exe_name).stem,
                    "exe": exe_name,
                    "path": exe_path,
                    "source": "running",
                    "running": True,
                })

            if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(snap)

    return results


def _scan_registry_apps() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    uninstall_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]

    for hive, subkey_path in uninstall_roots:
        try:
            with winreg.OpenKey(hive, subkey_path) as key:
                count = winreg.QueryInfoKey(key)[0]
                for i in range(count):
                    try:
                        subname = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, subname) as subkey:
                            def _val(name: str) -> str:
                                try:
                                    v, _ = winreg.QueryValueEx(subkey, name)
                                    return str(v) if v is not None else ""
                                except OSError:
                                    return ""

                            display_name = _val("DisplayName").strip()
                            if not display_name:
                                continue

                            exe_path = _clean_exe_path(_val("DisplayIcon"))
                            if not exe_path:
                                install_loc = _val("InstallLocation").strip().strip('"')
                                if install_loc and os.path.isdir(install_loc):
                                    try:
                                        exes = [
                                            f for f in os.listdir(install_loc)
                                            if f.lower().endswith(".exe") and not _is_uninstaller_or_noise(f)
                                        ]
                                        if len(exes) == 1:
                                            exe_path = os.path.join(install_loc, exes[0])
                                        elif exes:
                                            dn_low = re.sub(r"[^a-z0-9]", "", display_name.lower())
                                            for ex in exes:
                                                stem = re.sub(r"[^a-z0-9]", "", Path(ex).stem.lower())
                                                if stem and (stem in dn_low or dn_low in stem):
                                                    exe_path = os.path.join(install_loc, ex)
                                                    break
                                    except OSError:
                                        pass

                            if not exe_path:
                                continue
                            exe_name = os.path.basename(exe_path)
                            if _is_uninstaller_or_noise(exe_name, display_name):
                                continue

                            results.append({
                                "name": display_name,
                                "exe": exe_name,
                                "path": exe_path,
                                "source": "installed",
                                "running": False,
                            })
                    except OSError:
                        continue
        except OSError:
            continue

    app_path_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
    ]
    for hive, subkey_path in app_path_roots:
        try:
            with winreg.OpenKey(hive, subkey_path) as key:
                count = winreg.QueryInfoKey(key)[0]
                for i in range(count):
                    try:
                        subname = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, subname) as subkey:
                            val, _ = winreg.QueryValueEx(subkey, "")
                            exe_path = _clean_exe_path(str(val))
                            if not exe_path:
                                continue
                            exe_name = os.path.basename(exe_path)
                            if _is_uninstaller_or_noise(exe_name):
                                continue
                            results.append({
                                "name": Path(exe_name).stem,
                                "exe": exe_name,
                                "path": exe_path,
                                "source": "installed",
                                "running": False,
                            })
                    except OSError:
                        continue
        except OSError:
            continue

    return results


def icon_id_for_path(exe_path: str) -> str:
    return hashlib.sha1(exe_path.lower().encode("utf-8")).hexdigest()[:16]


_ICON_EXTRACT_LOCK = threading.Lock()


def extract_icons_batch(exe_paths: list[str], icon_cache_dir: Path) -> None:
    """Extract only missing icons in a single PowerShell call (runs in background)."""
    icon_cache_dir.mkdir(parents=True, exist_ok=True)
    todo: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for p in exe_paths:
        if not p or not os.path.isfile(p):
            continue
        iid = icon_id_for_path(p)
        if iid in seen_ids:
            continue
        seen_ids.add(iid)
        out_png = icon_cache_dir / f"{iid}.png"
        if not out_png.exists():
            todo.append({"src": p, "dst": str(out_png)})

    if not todo:
        return

    with _ICON_EXTRACT_LOCK:
        # Re-check inside lock
        todo = [it for it in todo if not os.path.exists(it["dst"])]
        if not todo:
            return
        manifest_path = icon_cache_dir / "_extract_batch.json"
        manifest_path.write_text(json.dumps(todo), encoding="utf-8")

        ps = f"""
Add-Type -AssemblyName System.Drawing
$items = Get-Content -Raw -Path '{str(manifest_path).replace("'", "''")}' | ConvertFrom-Json
foreach ($it in $items) {{
    try {{
        $ico = [System.Drawing.Icon]::ExtractAssociatedIcon($it.src)
        if ($ico) {{
            $bmp = $ico.ToBitmap()
            $bmp.Save($it.dst, [System.Drawing.Imaging.ImageFormat]::Png)
            $bmp.Dispose()
            $ico.Dispose()
        }}
    }} catch {{}}
}}
"""
        try:
            log.debug("Extracting %d missing app icons in background...", len(todo))
            subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            log.debug("Finished icon extraction batch (%d items)", len(todo))
        except Exception as exc:
            log.warning("Icon extraction batch failed: %s", exc)
        finally:
            try:
                manifest_path.unlink(missing_ok=True)
            except OSError:
                pass


def scan_applications(icon_cache_dir: Path, extract_icons: bool = False, background_icons: bool = True) -> list[dict[str, Any]]:
    """
    Fast pure-Python scan of Start Menu + Registry + Running processes (~50-150ms).
    Icons are served from .icon_cache/ immediately; any missing icons extract asynchronously
    in the background so the UI never waits.
    """
    running = get_running_processes_fast()
    shortcuts = _scan_start_menu_fast()
    reg_apps = _scan_registry_apps()

    merged: dict[str, dict[str, Any]] = {}

    def _upsert(entry: dict[str, Any], priority: int) -> None:
        key = entry["exe"].lower()
        existing = merged.get(key)
        if existing is None:
            merged[key] = {
                "name": entry["name"],
                "exe": entry["exe"],
                "path": entry["path"],
                "running": bool(entry.get("running", False)),
                "sources": [entry["source"]],
                "_priority": priority,
            }
        else:
            if entry["source"] not in existing["sources"]:
                existing["sources"].append(entry["source"])
            if entry.get("running"):
                existing["running"] = True
            if priority > existing["_priority"]:
                existing["name"] = entry["name"]
                if entry["path"]:
                    existing["path"] = entry["path"]
                existing["_priority"] = priority
            elif not existing["path"] and entry["path"]:
                existing["path"] = entry["path"]

    # Priority: startmenu (3) > installed registry (2) > running (1)
    for r in running:
        _upsert(r, 1)
    for reg in reg_apps:
        _upsert(reg, 2)
    for sc in shortcuts:
        _upsert(sc, 3)

    apps = list(merged.values())
    paths_for_icons = [a["path"] for a in apps if a["path"]]

    if extract_icons:
        extract_icons_batch(paths_for_icons, icon_cache_dir)
    elif background_icons:
        threading.Thread(
            target=extract_icons_batch,
            args=(paths_for_icons, icon_cache_dir),
            daemon=True,
        ).start()

    for a in apps:
        a.pop("_priority", None)
        if a["path"]:
            iid = icon_id_for_path(a["path"])
            a["iconUrl"] = f"/api/icon/{iid}.png"
        else:
            a["iconUrl"] = None

    apps.sort(key=lambda x: (not x["running"], x["name"].lower()))
    return apps


def refresh_running_flags(apps: list[dict[str, Any]], icon_cache_dir: Path) -> list[dict[str, Any]]:
    """Update only the running flags (~10ms) and merge any newly launched processes."""
    running = get_running_processes_fast()
    running_map = {r["exe"].lower(): r for r in running}
    by_exe = {a["exe"].lower(): a for a in apps}

    for a in apps:
        a["running"] = a["exe"].lower() in running_map

    new_paths: list[str] = []
    for key, r in running_map.items():
        if key not in by_exe:
            iid = icon_id_for_path(r["path"]) if r["path"] else None
            apps.append({
                "name": r["name"],
                "exe": r["exe"],
                "path": r["path"],
                "running": True,
                "sources": ["running"],
                "iconUrl": f"/api/icon/{iid}.png" if iid else None,
            })
            if r["path"]:
                new_paths.append(r["path"])

    if new_paths:
        threading.Thread(
            target=extract_icons_batch,
            args=(new_paths, icon_cache_dir),
            daemon=True,
        ).start()

    apps.sort(key=lambda x: (not x["running"], x["name"].lower()))
    return apps
