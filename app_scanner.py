"""
Windows installed & running application scanner + icon extractor.
Discovers apps from:
  1. Start Menu shortcuts (.lnk)
  2. Windows Registry (Uninstall & App Paths)
  3. Currently running processes
Extracts real .exe icons into a local cache folder for crisp GUI rendering.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import winreg
from pathlib import Path
from typing import Any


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
}


def _clean_exe_path(raw: str | None) -> str | None:
    if not raw:
        return None
    s = raw.strip().strip('"').strip("'")
    # Handle DisplayIcon format like "C:\path\app.exe,0"
    if "," in s:
        s = s.split(",", 1)[0].strip().strip('"')
    # Expand environment variables
    s = os.path.expandvars(s)
    if s.lower().endswith(".exe") and os.path.isfile(s):
        return os.path.normpath(s)
    # Try extracting .exe path from command line string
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
                                    # Look for a primary .exe in the install folder
                                    try:
                                        exes = [
                                            f for f in os.listdir(install_loc)
                                            if f.lower().endswith(".exe") and not _is_uninstaller_or_noise(f)
                                        ]
                                        if len(exes) == 1:
                                            exe_path = os.path.join(install_loc, exes[0])
                                        elif exes:
                                            # Prefer exe whose stem is in display_name
                                            dn_low = re.sub(r"[^a-z0-9]", "", display_name.lower())
                                            best = None
                                            for ex in exes:
                                                stem = re.sub(r"[^a-z0-9]", "", Path(ex).stem.lower())
                                                if stem and (stem in dn_low or dn_low in stem):
                                                    best = ex
                                                    break
                                            if best:
                                                exe_path = os.path.join(install_loc, best)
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

    # Also scan App Paths registry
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


def _run_ps_json(ps_script: str, timeout: int = 25) -> Any:
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
    )
    out = (proc.stdout or "").strip()
    if not out:
        return []
    try:
        data = json.loads(out)
        if isinstance(data, dict):
            return [data]
        return data
    except json.JSONDecodeError:
        return []


def _scan_start_menu_and_running() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    ps = r"""
$ErrorActionPreference = 'SilentlyContinue'
$sh = New-Object -ComObject WScript.Shell
$dirs = @(
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
    "$env:USERPROFILE\Desktop"
)
$shortcuts = @()
foreach ($d in $dirs) {
    if (Test-Path $d) {
        Get-ChildItem -Path $d -Recurse -Filter '*.lnk' | ForEach-Object {
            try {
                $sc = $sh.CreateShortcut($_.FullName)
                $tp = $sc.TargetPath
                if ($tp -and $tp.ToLower().EndsWith('.exe') -and (Test-Path $tp)) {
                    $shortcuts += [PSCustomObject]@{
                        name = $_.BaseName
                        path = $tp
                    }
                }
            } catch {}
        }
    }
}

$procs = @()
$seen = @{}
Get-Process | ForEach-Object {
    try {
        $p = $_.Path
        if ($p -and (Test-Path $p)) {
            $k = $p.ToLower()
            if (-not $seen.ContainsKey($k)) {
                $seen[$k] = $true
                $desc = $_.Description
                if (-not $desc) { $desc = $_.ProcessName }
                $procs += [PSCustomObject]@{
                    name = $desc
                    path = $p
                    pid  = $_.Id
                }
            }
        }
    } catch {}
}

[PSCustomObject]@{
    shortcuts = $shortcuts
    running   = $procs
} | ConvertTo-Json -Depth 4 -Compress
"""
    raw = _run_ps_json(ps, timeout=25)
    if isinstance(raw, list) and raw:
        raw = raw[0]
    if not isinstance(raw, dict):
        return [], []

    shortcuts_out: list[dict[str, Any]] = []
    for item in (raw.get("shortcuts") or []):
        exe_path = _clean_exe_path(item.get("path"))
        if not exe_path:
            continue
        exe_name = os.path.basename(exe_path)
        name = str(item.get("name") or "").strip() or Path(exe_name).stem
        if _is_uninstaller_or_noise(exe_name, name):
            continue
        shortcuts_out.append({
            "name": name,
            "exe": exe_name,
            "path": exe_path,
            "source": "startmenu",
            "running": False,
        })

    running_out: list[dict[str, Any]] = []
    for item in (raw.get("running") or []):
        exe_path = _clean_exe_path(item.get("path"))
        if not exe_path:
            continue
        exe_name = os.path.basename(exe_path)
        name = str(item.get("name") or "").strip() or Path(exe_name).stem
        if _is_uninstaller_or_noise(exe_name, name):
            continue
        running_out.append({
            "name": name,
            "exe": exe_name,
            "path": exe_path,
            "source": "running",
            "running": True,
        })

    return shortcuts_out, running_out


def icon_id_for_path(exe_path: str) -> str:
    return hashlib.sha1(exe_path.lower().encode("utf-8")).hexdigest()[:16]


def extract_icons_batch(exe_paths: list[str], icon_cache_dir: Path) -> None:
    """Extract missing icons in a single PowerShell call using System.Drawing."""
    icon_cache_dir.mkdir(parents=True, exist_ok=True)
    todo: list[dict[str, str]] = []
    for p in exe_paths:
        if not p or not os.path.isfile(p):
            continue
        iid = icon_id_for_path(p)
        out_png = icon_cache_dir / f"{iid}.png"
        if not out_png.exists():
            todo.append({"src": p, "dst": str(out_png)})

    if not todo:
        return

    # Write manifest to a temp JSON file inside cache dir to avoid command-line length limits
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
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
    except Exception:
        pass
    finally:
        try:
            manifest_path.unlink(missing_ok=True)
        except OSError:
            pass


def scan_applications(icon_cache_dir: Path, extract_icons: bool = True) -> list[dict[str, Any]]:
    """
    Scan installed + Start Menu + running apps, deduplicate by exe filename (lowercase),
    prefer Start Menu display names > Uninstall display names > Running process names.
    """
    shortcuts, running = _scan_start_menu_and_running()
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
                existing["path"] = entry["path"]
                existing["_priority"] = priority

    # Priority: startmenu (3) > installed registry (2) > running (1)
    for r in running:
        _upsert(r, 1)
    for reg in reg_apps:
        _upsert(reg, 2)
    for sc in shortcuts:
        _upsert(sc, 3)

    apps = list(merged.values())
    if extract_icons:
        extract_icons_batch([a["path"] for a in apps], icon_cache_dir)

    for a in apps:
        a.pop("_priority", None)
        iid = icon_id_for_path(a["path"])
        png_exists = (icon_cache_dir / f"{iid}.png").is_file()
        a["iconUrl"] = f"/api/icon/{iid}.png" if png_exists else None

    apps.sort(key=lambda x: (not x["running"], x["name"].lower()))
    return apps
