"""
Proxifier .ppx XML profile parser, safe editor, backup manager, and reloader.
Preserves all Proxifier settings, options, proxies, chains, and credentials untouched.
"""

from __future__ import annotations

import ctypes
import datetime
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import logger as app_logger

log = app_logger.get_logger("ppx")


DEFAULT_PROXIFIER_PATHS = [
    r"C:\Program Files (x86)\Proxifier\Proxifier.exe",
    r"C:\Program Files\Proxifier\Proxifier.exe",
]


def find_proxifier_exe() -> str | None:
    for candidate in DEFAULT_PROXIFIER_PATHS:
        if os.path.isfile(candidate):
            return candidate
    return None


def find_profiles() -> list[dict[str, str]]:
    appdata = os.environ.get("APPDATA", "")
    search_dirs = [
        Path(appdata) / "Proxifier4" / "Profiles",
        Path(appdata) / "Proxifier" / "Profiles",
    ]
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for d in search_dirs:
        if d.is_dir():
            for p in sorted(d.glob("*.ppx")):
                key = str(p.resolve()).lower()
                if key not in seen:
                    seen.add(key)
                    found.append({
                        "name": p.stem,
                        "filename": p.name,
                        "path": str(p.resolve()),
                    })
    return found


def parse_applications(raw: str | None) -> list[str]:
    if not raw:
        return []
    parts = [item.strip() for item in raw.split(";")]
    return [p for p in parts if p]


def format_applications(apps: list[str]) -> str:
    seen: set[str] = set()
    cleaned: list[str] = []
    for app in apps:
        a = app.strip()
        if not a:
            continue
        low = a.lower()
        if low not in seen:
            seen.add(low)
            cleaned.append(a)
    return "; ".join(cleaned)


def parse_profile(ppx_path: str) -> dict[str, Any]:
    path = Path(ppx_path)
    if not path.is_file():
        raise FileNotFoundError(f"Profile not found: {ppx_path}")

    tree = ET.parse(path)
    root = tree.getroot()

    proxies: list[dict[str, Any]] = []
    proxy_list = root.find("ProxyList")
    if proxy_list is not None:
        for pr in proxy_list.findall("Proxy"):
            pid = pr.attrib.get("id", "")
            ptype = pr.attrib.get("type", "SOCKS5")
            addr = (pr.findtext("Address") or "").strip()
            port = (pr.findtext("Port") or "").strip()
            label = (pr.findtext("Label") or "").strip()
            display = f"{label} ({ptype} {addr}:{port})" if label else f"Proxy #{pid} ({ptype} {addr}:{port})"
            proxies.append({
                "id": pid,
                "type": ptype,
                "address": addr,
                "port": port,
                "label": label,
                "display": display,
            })

    chains: list[dict[str, Any]] = []
    chain_list = root.find("ChainList")
    if chain_list is not None:
        for ch in chain_list.findall("Chain"):
            cid = ch.attrib.get("id", "")
            ctype = ch.attrib.get("type", "simple")
            cname = (ch.findtext("Name") or f"Chain #{cid}").strip()
            chains.append({
                "id": cid,
                "type": ctype,
                "name": cname,
                "display": f"{cname} (Chain #{cid})",
            })

    rules: list[dict[str, Any]] = []
    rule_list = root.find("RuleList")
    if rule_list is not None:
        for idx, r in enumerate(rule_list.findall("Rule")):
            enabled = r.attrib.get("enabled", "true").lower() == "true"
            action_el = r.find("Action")
            action_type = action_el.attrib.get("type", "Direct") if action_el is not None else "Direct"
            action_value = (action_el.text or "").strip() if action_el is not None else ""
            name = (r.findtext("Name") or f"Rule {idx + 1}").strip()
            apps_raw = r.findtext("Applications")
            targets = (r.findtext("Targets") or "").strip()
            ports = (r.findtext("Ports") or "").strip()
            is_default = (name.lower() == "default" and not apps_raw and not targets and not ports)

            rules.append({
                "index": idx,
                "name": name,
                "enabled": enabled,
                "actionType": action_type,
                "actionValue": action_value,
                "applications": parse_applications(apps_raw),
                "targets": targets,
                "ports": ports,
                "isDefault": is_default,
            })

    return {
        "path": str(path.resolve()),
        "filename": path.name,
        "proxies": proxies,
        "chains": chains,
        "rules": rules,
    }


def _indent_tabs(elem: ET.Element, level: int = 0) -> None:
    """Format XML with tabs to match Proxifier's native .ppx indentation."""
    i = "\n" + "\t" * level
    if len(elem):
        if not elem.text or not elem.text.strip():
            elem.text = i + "\t"
        if not elem.tail or not elem.tail.strip():
            elem.tail = i
        for child in elem:
            _indent_tabs(child, level + 1)
        if not child.tail or not child.tail.strip():
            child.tail = i
    else:
        if level and (not elem.tail or not elem.tail.strip()):
            elem.tail = i


def backup_profile(ppx_path: str, backup_dir: Path) -> str:
    backup_dir.mkdir(parents=True, exist_ok=True)
    src = Path(ppx_path)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    dst = backup_dir / f"{src.stem}_{stamp}.ppx.bak"
    shutil.copy2(src, dst)
    # Keep last 20 backups to avoid unbounded growth
    backups = sorted(backup_dir.glob(f"{src.stem}_*.ppx.bak"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in backups[20:]:
        try:
            old.unlink()
        except OSError:
            pass
    return str(dst)


def save_rules(ppx_path: str, rules_payload: list[dict[str, Any]], backup_dir: Path) -> dict[str, Any]:
    path = Path(ppx_path)
    if not path.is_file():
        raise FileNotFoundError(f"Profile not found: {ppx_path}")

    backup_path = backup_profile(ppx_path, backup_dir)

    tree = ET.parse(path)
    root = tree.getroot()

    rule_list = root.find("RuleList")
    if rule_list is None:
        rule_list = ET.SubElement(root, "RuleList")
    else:
        rule_list.clear()

    for r in rules_payload:
        rule_el = ET.SubElement(rule_list, "Rule", {
            "enabled": "true" if r.get("enabled", True) else "false"
        })
        action_type = str(r.get("actionType") or "Direct")
        action_val = str(r.get("actionValue") or "").strip()
        action_el = ET.SubElement(rule_el, "Action", {"type": action_type})
        if action_type in ("Proxy", "Chain") and action_val:
            action_el.text = action_val

        apps = r.get("applications") or []
        apps_str = format_applications(apps)
        if apps_str:
            apps_el = ET.SubElement(rule_el, "Applications")
            apps_el.text = apps_str

        targets = str(r.get("targets") or "").strip()
        if targets:
            t_el = ET.SubElement(rule_el, "Targets")
            t_el.text = targets

        ports = str(r.get("ports") or "").strip()
        if ports:
            p_el = ET.SubElement(rule_el, "Ports")
            p_el.text = ports

        name_el = ET.SubElement(rule_el, "Name")
        name_el.text = str(r.get("name") or "Rule").strip() or "Rule"

    _indent_tabs(root)
    xml_body = ET.tostring(root, encoding="unicode")
    full_xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + xml_body + "\n"

    # Atomic write via temp file
    tmp_path = path.with_suffix(".ppx.tmp")
    tmp_path.write_text(full_xml, encoding="utf-8")
    os.replace(tmp_path, path)
    log.info("Saved %d rules to %s (backup: %s)", len(rules_payload), path.resolve(), backup_path)

    return {
        "saved": True,
        "path": str(path.resolve()),
        "backupPath": backup_path,
    }


def reload_proxifier(ppx_path: str, proxifier_exe: str | None = None) -> dict[str, Any]:
    exe = proxifier_exe or find_proxifier_exe()
    if not exe or not os.path.isfile(exe):
        log.warning("reload_proxifier: Proxifier.exe not found")
        return {
            "reloaded": False,
            "error": "Proxifier.exe not found. Please set its path or reload manually in Proxifier.",
        }
    resolved_ppx = str(Path(ppx_path).resolve())
    try:
        # Proxifier supports: Proxifier.exe "<profile.ppx>" silent-load
        proc = subprocess.run(
            [exe, resolved_ppx, "silent-load"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        log.info("Proxifier silent-load rc=%d exe=%s profile=%s stderr=%s", proc.returncode, exe, resolved_ppx, (proc.stderr or "").strip())
        return {
            "reloaded": proc.returncode == 0,
            "returnCode": proc.returncode,
            "exe": exe,
            "message": "Proxifier reloaded profile silently." if proc.returncode == 0 else (proc.stderr or f"Exited with code {proc.returncode}"),
        }
    except OSError as exc:
        if getattr(exc, "winerror", None) == 740:
            # Proxifier.exe requires elevation (UAC); use ShellExecuteW("runas") so Windows prompts cleanly.
            log.info("Proxifier requires elevation (WinError 740); invoking ShellExecuteW runas for %s", resolved_ppx)
            params = f'"{resolved_ppx}" silent-load'
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 0)
            if rc > 32:
                log.info("ShellExecuteW runas succeeded (rc=%d)", rc)
                return {
                    "reloaded": True,
                    "elevated": True,
                    "exe": exe,
                    "message": "Proxifier reloaded profile (via UAC elevation).",
                }
            log.warning("ShellExecuteW runas failed or cancelled (rc=%d)", rc)
            return {
                "reloaded": False,
                "error": "UAC elevation was cancelled. Profile was saved — click Yes on UAC or reload manually in Proxifier.",
            }
        log.exception("reload_proxifier OSError: %s", exc)
        return {
            "reloaded": False,
            "error": str(exc),
        }
    except Exception as exc:
        log.exception("reload_proxifier failed: %s", exc)
        return {
            "reloaded": False,
            "error": str(exc),
        }
