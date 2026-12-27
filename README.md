# Proxifier Visual Rule Editor (Proxifier Rule Studio)

A lightweight, zero-dependency Windows visual GUI for editing **Proxifier 4** (`.ppx`) rules by picking installed and running applications from a searchable checklist.

## Features
- **Auto-detects Proxifier 4** profiles in `%APPDATA%\Proxifier4\Profiles` and `Proxifier.exe` for one-click silent reload (`Proxifier.exe <profile.ppx> silent-load`).
- **Visual App Picker**: Scans Start Menu shortcuts, Desktop shortcuts, Windows Uninstall / App Paths registry entries, and currently running processes, complete with real extracted `.exe` icons.
- **Full Rule Management**: Select any rule (e.g., your `exception` / Direct bypass rule), add new rules, reorder rule priority, switch actions (`Direct`, `Block`, or any configured `Proxy` / `Chain`), toggle enabled state, or edit Targets & Ports.
- **Browse & Custom `.exe`**: Pick any `.exe` via native Windows File Explorer dialog or type CLI/custom executables (e.g. `gcc.exe`, `python.exe`).
- **Safe Editing**: Preserves all `<Options>`, `<ProxyList>`, `<ChainList>`, and credentials untouched. Automatically saves a timestamped `.ppx.bak` backup in `backups/` before every write.

## Requirements
- Windows 10 / 11
- Python 3.10+ (uses only Python standard library — no `pip install` needed)

## How to Run
- Double-click **`launch.bat`** (shows console log) or **`launch_silent.vbs`** (runs in background without a console window).
- Or run from terminal:
  ```powershell
  python server.py
  ```
- The app opens automatically in a standalone desktop window (`msedge --app=...` / Chrome app mode, or your default browser).
- Press **Ctrl+S** or click **Save & Reload Proxifier** to apply changes immediately.
