# RoadCraft — Route Autopilot

A mod for **RoadCraft** that lets you plot custom point-to-point autopilot routes directly on the map (eagle mode) for **any player vehicle** — the vehicle drives itself from A to B and engages the handbrake on arrival.

## Features

- Works with **any player vehicle**, including vehicles without vanilla AI routing (scouts, cranes, harvesters, forwarders, heavy haulers, mobile bases, etc.).
- Add, insert between segments, drag, and delete waypoints directly on the map — works on terrain, roads, and **player-built bridges**.
- Edit routes **on the fly** (the vehicle keeps driving until you confirm the updated route).
- Route line is visible only on the map; passed waypoints disappear automatically.
- Shows the autopilot map icon (`AiTruckOnRoute`) while driving.
- Automatically engages the **handbrake** on route finish or cancel.
- **Auto-localized** (English by default; automatically switches to Russian when the game language is set to Russian).

## Controls (Map / Eagle Mode)

| Action | Key / Mouse |
|---|---|
| Start / edit route | Hover a vehicle or its map icon → **Y** |
| Add waypoint at the end | **Left Click** on ground / bridge |
| Insert waypoint between two points | **Left Click** near the route line |
| Move waypoint | Hover, hold **Left Click**, drag |
| Delete waypoint | Hover waypoint → **Right Click** |
| Start driving / save changes | **Y** |
| Cancel route | **Backspace** |

## Installation

### Option 1 — via [RoadCraft Mod Manager](https://github.com/FujiwaraNooMokou/roadcraft-mod-manager) (Recommended, compatible with other mods)
1. Download [RoadCraft Mod Manager](https://github.com/FujiwaraNooMokou/roadcraft-mod-manager/releases) and `roadcraft-route-autopilot-v1.0.2.zip` from [Releases](https://github.com/FujiwaraNooMokou/roadcraft-route-autopilot/releases).
2. In **RoadCraft Mod Manager**, click **+ ZIP** and select the mod archive.
3. Enable **Route Autopilot** and click **Apply to game**.

### Option 2 — Standalone Auto-Installer (Python 3.10+)
1. Extract `roadcraft-route-autopilot-v1.0.2.zip` anywhere and close RoadCraft.
2. Run `Install_RouteAutopilot.bat`.  
   The script automatically finds your game, backs up vanilla files to `.work/backup/`, compiles the mod for your current game version, installs it, and regenerates `.cache`.
3. To uninstall, run `Uninstall_RouteAutopilot.bat`.

### Option 3 — Manual `.pak` Install (7-Zip / WinRAR, no Python required)
Download `RouteAutopilot_Manual-v1.0.2.zip` from [Releases](https://github.com/FujiwaraNooMokou/roadcraft-route-autopilot/releases) (or build it yourself for your game version via `Build_Manual_Files.bat`) and follow `MANUAL_INSTALL.txt` inside the archive.

## Limitations

- Designed for **single-player** (or host).
- Active routes are not persisted across game restarts (after loading a save, the vehicle remains parked).
- Safe to uninstall at any time — does not corrupt saves.

## Disclaimer

Unofficial fan-made mod. Contains no original game files or assets and is not affiliated with Saber Interactive or Focus Entertainment.
