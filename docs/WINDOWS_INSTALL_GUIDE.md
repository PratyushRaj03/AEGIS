# AEGIS Windows Installation Guide (`v0.10.0`)

## System Requirements

- **Operating System:** Windows 10 or Windows 11 (64-bit / x64)
- **Permissions:** Standard Windows user account — **no Administrator elevation required** (`PrivilegesRequired=lowest`)
- **Disk Space:** ~350 MB free for installed binaries (`%LOCALAPPDATA%\Programs\AEGIS`) plus local workspace storage (`%LOCALAPPDATA%\AEGIS`)
- **Npcap (Optional — Live NIC Sniffing Only):** Core offline PCAP/PCAPNG import, controlled loopback replay, CSV ingestion, ML detection, deterministic behavioral rules, event correlation, LangGraph agents, and PDF/JSON reporting run without Npcap, Python, Docker, or internet access. Real network interface capture (`npcap_live` mode) requires [Npcap](https://npcap.com/) installed with capture permissions.

---

## Checksum Verification & SmartScreen Warning

Before running `AEGIS_Setup_0.10.0.exe`, verify its SHA-256 digest against `SHA256SUMS.txt`:

```powershell
Get-FileHash .\AEGIS_Setup_0.10.0.exe -Algorithm SHA256
```

Verified staged `v0.10.0` checksums (`dist/staging_v0.10.0/installer/SHA256SUMS.txt`):
- `AEGIS_Setup_0.10.0.exe`: `6f2ab55a9e25a507012460d89578c2cb1da112dc3ee2a9015ccb1f4d3fa8900b` (`111,553,595` bytes)
- `dist/staging_v0.10.0/AEGIS/AEGIS.exe`: `aaf205c44410873f889cf51de8b15905ce66b878cbb22706c30b0cb3445de23f` (`38,018,516` bytes)

> **SmartScreen Notice:** `AEGIS_Setup_0.10.0.exe` and `AEGIS.exe` are currently **unsigned** (`Get-AuthenticodeSignature` status: `NotSigned`). Windows SmartScreen may display *"Windows protected your PC / Unknown publisher"* on initial execution until signed with a trusted code-signing certificate.

---

## Installation & Upgrades

### Interactive Wizard
1. Launch `AEGIS_Setup_0.10.0.exe`.
2. Choose an installation folder (defaults to `%LOCALAPPDATA%\Programs\AEGIS`).
3. Optionally select Desktop shortcut creation and complete installation.

### Silent Automated Installation
```powershell
.\AEGIS_Setup_0.10.0.exe /SP- /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

### Upgrading from `v0.8.3` / `v0.9.0`
Run `AEGIS_Setup_0.10.0.exe` over the existing installation directory. All user data under `%LOCALAPPDATA%\AEGIS` is preserved, an automatic consistent SQLite pre-upgrade backup snapshot (`%LOCALAPPDATA%\AEGIS\data\backups\pre_upgrade_*.db`) is written before schema upgrade (`7.0.0-phase7 -> 9.0.0-phase9 -> 10.0.0-phase10`), and existing models/incidents/reports remain intact.

---

## Storage Layout & Backup Recovery

| Path | Contents | Preserved Across Upgrades & Uninstalls? |
| :--- | :--- | :--- |
| `%LOCALAPPDATA%\Programs\AEGIS` | Executable (`AEGIS.exe`), Qt runtime, bundled assets, `defaults/models` | Replaced on upgrade / removed on uninstall |
| `%LOCALAPPDATA%\AEGIS\data\aegis.db` | SQLite database (`10.0.0-phase10`) | **Yes — always preserved** |
| `%LOCALAPPDATA%\AEGIS\data\backups\` | Pre-upgrade consistent SQLite `.db` snapshots (retains latest 3) | **Yes — always preserved** |
| `%LOCALAPPDATA%\AEGIS\data\models\` | Seeded default + custom ML models (`.joblib` + `.meta.json`) | **Yes — always preserved** |
| `%LOCALAPPDATA%\AEGIS\data\reports\` | Exported PDF, JSON, and SHA-256 case packages | **Yes — always preserved** |
| `%LOCALAPPDATA%\AEGIS\logs\` | Rotating diagnostic logs (`aegis.log`, `self_check.json`, `startup_error.log`) | **Yes — always preserved** |

**Manual Backup & Recovery:** Copy `%LOCALAPPDATA%\AEGIS\data\aegis.db` (or restore any snapshot from `%LOCALAPPDATA%\AEGIS\data\backups\pre_upgrade_*.db` over `aegis.db`) while `AEGIS.exe` is closed. On next launch, AEGIS checks `PRAGMA quick_check` and recovers any previously interrupted background tasks automatically.

---

## Uninstallation & Troubleshooting

- **Uninstalling:** Use Windows **Installed Apps** or `{app}\unins000.exe`. Binaries and shortcuts are removed cleanly while `%LOCALAPPDATA%\AEGIS` stays intact.
- **Diagnostics:** Use Start Menu **AEGIS (Diagnostic Mode)** (`AEGIS.exe --diagnostic`) or run `AEGIS.exe --self-check` to inspect JSON health output at `%LOCALAPPDATA%\AEGIS\logs\self_check.json`.
- **Npcap Unavailable:** If `Live Telemetry Monitor` reports `Npcap/libpcap not installed`, switch mode to **Controlled Loopback/PCAP Replay** or install Npcap on Windows for authorized NIC sniffing.
