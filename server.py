"""
Proxifier Visual Rule Editor — Local HTTP server (Python 3.12 stdlib only).
Serves the web UI and provides REST endpoints for:
  - Discovering/loading/saving Proxifier .ppx profiles
  - Scanning installed & running Windows apps + serving cached app icons
  - Native Windows file picker for browsing .exe or .ppx files
  - Silently reloading Proxifier with the updated profile
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import subprocess
import sys
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import app_scanner
import logger as app_logger
import ppx_manager

log = app_logger.get_logger("server")

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
ICON_CACHE_DIR = BASE_DIR / ".icon_cache"
APP_CACHE_FILE = ICON_CACHE_DIR / "_apps_cache.json"
BACKUP_DIR = BASE_DIR / "backups"

# In-memory cache of scanned apps so UI feels instant after first scan
_APP_CACHE_LOCK = threading.Lock()
_APP_CACHE: list[dict[str, Any]] | None = None


def _save_app_cache_disk(apps: list[dict[str, Any]]) -> None:
    try:
        ICON_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        APP_CACHE_FILE.write_text(json.dumps(apps, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def _load_app_cache_disk() -> list[dict[str, Any]] | None:
    try:
        if APP_CACHE_FILE.is_file():
            data = json.loads(APP_CACHE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list) and data:
                return data
    except Exception:
        pass
    return None


def get_cached_apps(force_refresh: bool = False) -> list[dict[str, Any]]:
    global _APP_CACHE
    t0 = time.perf_counter()
    with _APP_CACHE_LOCK:
        if not force_refresh:
            if _APP_CACHE is not None:
                _APP_CACHE = app_scanner.refresh_running_flags(_APP_CACHE, ICON_CACHE_DIR)
                log.debug("get_cached_apps(memory hit): %d apps in %.1fms", len(_APP_CACHE), (time.perf_counter() - t0) * 1000)
                return _APP_CACHE
            disk_apps = _load_app_cache_disk()
            if disk_apps is not None:
                _APP_CACHE = app_scanner.refresh_running_flags(disk_apps, ICON_CACHE_DIR)
                log.info("get_cached_apps(disk cache hit): %d apps in %.1fms", len(_APP_CACHE), (time.perf_counter() - t0) * 1000)
                # Silently refresh full installed list in background
                def _bg_refresh() -> None:
                    bt0 = time.perf_counter()
                    fresh = app_scanner.scan_applications(ICON_CACHE_DIR, extract_icons=False, background_icons=True)
                    with _APP_CACHE_LOCK:
                        global _APP_CACHE
                        _APP_CACHE = fresh
                    _save_app_cache_disk(fresh)
                    log.debug("Background full rescan finished: %d apps in %.1fms", len(fresh), (time.perf_counter() - bt0) * 1000)
                threading.Thread(target=_bg_refresh, daemon=True).start()
                return _APP_CACHE

        _APP_CACHE = app_scanner.scan_applications(ICON_CACHE_DIR, extract_icons=False, background_icons=True)
        _save_app_cache_disk(_APP_CACHE)
        log.info("get_cached_apps(full scan, force=%s): %d apps in %.1fms", force_refresh, len(_APP_CACHE), (time.perf_counter() - t0) * 1000)
        return _APP_CACHE


def open_windows_file_dialog(file_filter: str = "Executables (*.exe)|*.exe|All Files (*.*)|*.*", title: str = "Select File") -> str | None:
    """Open a native Windows OpenFileDialog via PowerShell (works cleanly from any thread)."""
    ps = f"""
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.OpenFileDialog
$dlg.Title = '{title.replace("'", "''")}'
$dlg.Filter = '{file_filter.replace("'", "''")}'
$dlg.Multiselect = $false
if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{
    Write-Output $dlg.FileName
}}
"""
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-STA", "-ExecutionPolicy", "Bypass", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=120,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        out = (proc.stdout or "").strip()
        return out if out else None
    except Exception:
        return None


class Handler(BaseHTTPRequestHandler):
    server_version = "ProxifierRuleGUI/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        log.debug("HTTP %s - %s", self.address_string(), format % args)

    def _send_json(self, data: Any, status: int = 200) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        body = self.rfile.read(length)
        return json.loads(body.decode("utf-8"))

    def _serve_file(self, file_path: Path, cache_control: str = "no-cache") -> None:
        if not file_path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")
            return
        mime, _ = mimetypes.guess_type(str(file_path))
        content = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", cache_control)
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path
        qs = parse_qs(parsed.query)

        try:
            if route == "/api/init":
                profiles = ppx_manager.find_profiles()
                proxifier_exe = ppx_manager.find_proxifier_exe()
                active_profile = None
                if profiles:
                    active_profile = ppx_manager.parse_profile(profiles[0]["path"])
                self._send_json({
                    "profiles": profiles,
                    "proxifierExe": proxifier_exe,
                    "activeProfile": active_profile,
                })
                return

            if route == "/api/profile":
                ppx_path = (qs.get("path") or [""])[0]
                if not ppx_path:
                    self._send_json({"error": "Missing path parameter"}, 400)
                    return
                data = ppx_manager.parse_profile(ppx_path)
                self._send_json(data)
                return

            if route == "/api/apps":
                refresh = (qs.get("refresh") or ["0"])[0] in ("1", "true", "yes")
                apps = get_cached_apps(force_refresh=refresh)
                self._send_json({"apps": apps, "count": len(apps)})
                return

            if route.startswith("/api/icon/"):
                fname = Path(unquote(route[len("/api/icon/"):])).name
                if not fname.endswith(".png"):
                    self.send_error(HTTPStatus.BAD_REQUEST)
                    return
                self._serve_file(ICON_CACHE_DIR / fname, cache_control="public, max-age=86400")
                return

            if route == "/favicon.ico":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.end_headers()
                return

            # Static files from web/
            if route == "/" or route == "":
                self._serve_file(WEB_DIR / "index.html")
                return

            rel = route.lstrip("/")
            candidate = (WEB_DIR / rel).resolve()
            if not str(candidate).startswith(str(WEB_DIR.resolve())):
                self.send_error(HTTPStatus.FORBIDDEN)
                return
            self._serve_file(candidate)

        except Exception as exc:
            log.exception("GET %s failed: %s", route, exc)
            self._send_json({"error": str(exc)}, 500)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path

        try:
            payload = self._read_json()

            if route == "/api/save":
                ppx_path = payload.get("path")
                rules = payload.get("rules")
                do_reload = bool(payload.get("reload", True))
                proxifier_exe = payload.get("proxifierExe") or None

                if not ppx_path or not isinstance(rules, list):
                    self._send_json({"error": "Invalid save payload"}, 400)
                    return

                save_res = ppx_manager.save_rules(ppx_path, rules, BACKUP_DIR)
                reload_res = None
                if do_reload:
                    reload_res = ppx_manager.reload_proxifier(ppx_path, proxifier_exe)

                updated_profile = ppx_manager.parse_profile(ppx_path)
                self._send_json({
                    "save": save_res,
                    "reload": reload_res,
                    "profile": updated_profile,
                })
                return

            if route == "/api/browse-exe":
                picked = open_windows_file_dialog(
                    "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*",
                    "Pick an Application (.exe)",
                )
                if not picked:
                    self._send_json({"cancelled": True})
                    return
                exe_name = os.path.basename(picked)
                app_scanner.extract_icons_batch([picked], ICON_CACHE_DIR)
                iid = app_scanner.icon_id_for_path(picked)
                png_exists = (ICON_CACHE_DIR / f"{iid}.png").is_file()
                self._send_json({
                    "cancelled": False,
                    "app": {
                        "name": Path(exe_name).stem,
                        "exe": exe_name,
                        "path": picked,
                        "running": False,
                        "sources": ["manual"],
                        "iconUrl": f"/api/icon/{iid}.png" if png_exists else None,
                    },
                })
                return

            if route == "/api/browse-ppx":
                picked = open_windows_file_dialog(
                    "Proxifier Profiles (*.ppx)|*.ppx|All Files (*.*)|*.*",
                    "Open Proxifier Profile (.ppx)",
                )
                if not picked:
                    self._send_json({"cancelled": True})
                    return
                profile = ppx_manager.parse_profile(picked)
                self._send_json({"cancelled": False, "profile": profile})
                return

            if route == "/api/log":
                lvl = str(payload.get("level") or "info").upper()
                msg = str(payload.get("message") or "")
                extra = payload.get("detail")
                if extra:
                    msg = f"{msg} | {extra}"
                if lvl == "ERROR":
                    log.error("[UI] %s", msg)
                elif lvl == "WARN":
                    log.warning("[UI] %s", msg)
                else:
                    log.debug("[UI] %s", msg)
                self._send_json({"ok": True})
                return

            self._send_json({"error": f"Unknown endpoint: {route}"}, 404)

        except Exception as exc:
            log.exception("POST %s failed: %s", route, exc)
            self._send_json({"error": str(exc)}, 500)


def launch_browser_app(url: str) -> None:
    """Try opening in Edge/Chrome --app mode for a clean desktop-app feel, else default browser."""
    browser_candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for b in browser_candidates:
        if os.path.isfile(b):
            try:
                subprocess.Popen([b, f"--app={url}", "--window-size=1180,780"])
                return
            except Exception:
                pass
    webbrowser.open(url)


def main() -> None:
    parser = argparse.ArgumentParser(description="Proxifier Visual Rule Editor")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18475)
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open the UI window")
    args = parser.parse_args()

    # Warm up app scan in background so UI loads instantly
    threading.Thread(target=get_cached_apps, daemon=True).start()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f"http://{args.host}:{args.port}"
    log.info("Proxifier Visual Rule Editor started at %s (logs: %s)", url, app_logger.LOG_FILE)
    print(f"Proxifier Visual Rule Editor running at {url}")
    print(f"Debug logs: {app_logger.LOG_FILE}")
    print("Press Ctrl+C to stop.")

    if not args.no_browser:
        threading.Timer(0.4, lambda: launch_browser_app(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.shutdown()


if __name__ == "__main__":
    main()
