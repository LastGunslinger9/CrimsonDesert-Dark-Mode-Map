# Dark Mode Map CSS Patcher

Patches Dark Mode Map into other mods

## Usage

1. Extract patcher folder.
2. Drop the mod `.zip` in the folder, then run `patch.bat`.
3. If no zip is present, `patch.bat` will prompt you to drag one in.

Colours are read from `colors.json`. Map mountain colours live in `gamecommon.css`; they are patched only if the target mod includes that file, otherwise the patcher notes that they were skipped.
