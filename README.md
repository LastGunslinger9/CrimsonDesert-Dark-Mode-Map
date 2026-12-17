# Dark Mode Map

Dark mode for the map with fully customizable color presets!

Install it with a mod manager — that's the recommended route. A standalone installer is still included at the bottom of this page if you'd rather not use one.

---

## Definitive Mod Manager (DMM) — Recommended

**Requires:** [Definitive Mod Manager (DMM)](https://www.nexusmods.com/crimsondesert/mods/633)

---

## Customization

All map colors are defined in **colors.json**. Each tool reads the copy sitting next to it, so edit the one in the folder you're using.

1. Open **colors.json** and change the `"mod"` values (e.g. `"#030608"`). Leave `"vanilla"` alone — that's what gets matched in the game file.
2. Apply it:
   - **DMM:** run **generate_json.bat** in `JSON-generator-tool/`, then load the `worldmap_darkmode.json` it writes
   - **Standalone:** re-run **install.bat**

Share your **colors.json** with others to share your preset.

Most entries patch `worldmapview.css`. Map mountains are styled from `gamecommon.css` instead, so their entries carry `"file": "gamecommon.css"`. All three tools apply them; the compatibility tool only when the target mod contains `gamecommon.css`.

> **Don't hand-edit the values inside `worldmap_darkmode.json`.** They're hex-encoded ASCII at fixed byte offsets, several colors repeat at multiple offsets, and some entries cover only part of a color — regenerate from **colors.json** instead.

---

## JSON Generator Tool (`JSON-generator-tool/`)

Rebuilds `worldmap_darkmode.json` from the current game files. Useful after a game update invalidates the byte offsets in the JSON mod — run this to regenerate a compatible file without needing a new mod release.

**Requires:** [Python 3](https://www.python.org/downloads/): Check **"Add python.exe to PATH"** during install.

1. Double-click **generate_json.bat**
2. It auto-detects your Steam install (or prompts for the path)
3. Installs required Python packages (`lz4`, `cryptography`) if missing
4. Extracts the current vanilla CSS from the game archives, recalculates all byte offsets, and writes `worldmap_darkmode.json` next to the bat

The output file can then be loaded directly with DMM.

> **Note:** This should produce a valid file after most game patches. It will only fail if Pearl Abyss significantly restructures the world map CSS — in which case a new mod release will be needed.

---

## Mod Compatibility Tool (`mod_compatibility_tool/`)

Patches Dark Mode Map colors into the `worldmapview.css` inside **another mod's zip** (e.g. No Fog of War).

**Requires:** [Python 3](https://www.python.org/downloads/): Check **"Add python.exe to PATH"** during install.

1. Drop the target mod `.zip` into the `mod_compatibility_tool/` folder
2. Double-click **patch.bat**
3. If no zip is detected automatically, you'll be prompted to enter the path

Colors are read from **colors.json** in the same folder. Edit them before running to customize.

---

## Standalone (install.bat)

> **Legacy method.** Use DMM above unless you specifically want an in-place patch without a mod manager.

**Requires:** [Python 3](https://www.python.org/downloads/): Check **"Add python.exe to PATH"** during install.

### Install

Double-click **install.bat**. It will:
1. Detect your Crimson Desert game folder via Steam (or prompt you to enter the path manually if not found)
2. Install required Python packages (`lz4`, `cryptography`) if missing
3. Patch the world map CSS in-place

### Uninstall

Double-click **uninstall.bat** to restore vanilla colors.

A backup of the original CSS is saved to the `backup/` folder on first install and is used for restoration.

### After a game update

Re-run **install.bat**. The patcher automatically re-reads the game's archive index to find the current file location, so it does not need updating between patches.
