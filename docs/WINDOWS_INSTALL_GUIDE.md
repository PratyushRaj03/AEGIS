# AEGIS Windows Installation Guide (`v0.8.3`)

## System Requirements

- **Operating System:** Windows 10 or Windows 11 (64-bit / x64)
- **Permissions:** Standard user account — **no Administrator elevation required** (`PrivilegesRequired=lowest`)
- **Disk Space:** ~350 MB free for installed binaries (`%LOCALAPPDATA%\Programs\AEGIS`) plus local workspace storage (`%LOCALAPPDATA%\AEGIS`)
- **Network / Optional Tools:** Runs 100% offline by default; no Python installation, Npcap, Docker, or Ollama daemon is required for core telemetry/CSV/ML/orchestration/reporting workflows. (Live NIC capture requires Npcap; optional local LLM synthesis requires local Ollama.)

---

## Installer Checksum Verification

Before running `AEGIS_Setup_0.8.3.exe`, verify its SHA-256 checksum against `SHA256SUMS.txt`:

```powershell
Get-FileHash .\AEGIS_Setup_0.8.3.exe -Algorithm SHA256
```

Verified `v0.8.3` release build checksums:

- `AEGIS_Setup_0.8.3.exe`: `72bec4059bddbb77bf4f46a59027fd1c050bd4933637ac4df5a358dc77069522` (`111,364,886` bytes)
- `dist/AEGIS/AEGIS.exe`: `53ea57251c52091d815b61af610af61f64a28fce9b8bdf86e235fad0ff06473c` (`37,830,262` bytes)

> Note: Neither binary is Authenticode code-signed with a commercial EV certificate; Windows SmartScreen may prompt **"Unknown publisher"** until signed with an organizational certificate.

---

## Interactive & Silent Installation

### Interactive Wizard
1. Double-click `AEGIS_Setup_0.8.3.exe`.
2. Choose an installation folder (defaults to `%LOCALAPPDATA%\Programs\AEGIS`).
3. Optionally enable the Desktop shortcut and finish installation.

### Silent Enterprise / Automated Installation
```powershell
.\AEGIS_Setup_0.8.3.exe /SP- /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

---

## Storage Layout (Clean Separation)

| Location | Contents | Preserved Across Upgrades & Uninstalls? |
| :--- | :--- | :--- |
| `%LOCALAPPDATA%\Programs\AEGIS` | Read-only application executable (`AEGIS.exe`), Qt runtime, static assets, `defaults/models` bundle | Replaced on upgrade / removed on uninstall |
| `%LOCALAPPDATA%\AEGIS\data\aegis.db` | SQLite database (`7.0.0-phase7`) | **Yes — always preserved** |
| `%LOCALAPPDATA%\AEGIS\data\models\` | Seeded default + user-trained ML models (`.joblib` + `.meta.json`) | **Yes — always preserved** |
| `%LOCALAPPDATA%\AEGIS\data\raw_datasets\` & `processed_datasets\` | Imported & normalized datasets | **Yes — always preserved** |
| `%LOCALAPPDATA%\AEGIS\data\reports\` | Exported PDF & JSON incident reports | **Yes — always preserved** |
| `%LOCALAPPDATA%\AEGIS\logs\` | Rotating diagnostic logs (`aegis.log`, `self_check.json`, `startup_error.log`) | **Yes — always preserved** |

Override the data root at runtime by setting `AEGIS_BASE_DIR` before launching `AEGIS.exe`.

---

## Upgrades, Diagnostics & Uninstallation

- **Upgrades:** Run the newer `AEGIS_Setup_<version>.exe` into the same install directory. Existing database records, trained models, imported datasets, and reports remain untouched; newly bundled defaults are seeded only if missing.
- **Diagnostic Mode:** Launch **Start Menu -> AEGIS -> AEGIS (Diagnostic Mode)** or run `AEGIS.exe --diagnostic` for `DEBUG` logs and startup health notifications, or `AEGIS.exe --self-check` for a headless JSON check in `logs\self_check.json`.
- **Uninstalling:** Use Windows **Installed Apps** or `{app}\unins000.exe`. Uninstalling removes program binaries and Start Menu shortcuts cleanly while leaving `%LOCALAPPDATA%\AEGIS` intact. Delete `%LOCALAPPDATA%\AEGIS` manually only if you wish to erase all investigations and reports.
