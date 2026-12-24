<p align="center">
  <img src="./assets/logo.svg" alt="AEGIS Logo" width="88" height="88" />
</p>

<h1 align="center">AEGIS</h1>

<p align="center">
  <strong>Investigate threats. Understand attacks. Take control.</strong>
</p>

<p align="center">
  AEGIS is a standalone Windows cybersecurity investigation workstation built with Python and PySide6 that combines network telemetry analysis, machine-learning detection, cached threat intelligence, cross-source event correlation, and six specialized AI agents orchestrated with LangGraph.
</p>

<p align="center">
  <a href="https://aegis-website-blush.vercel.app"><strong>Official Website</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="https://github.com/PratyushRaj03/AEGIS/releases/download/v0.10.1/AEGIS_Setup_0.10.1.exe"><strong>Download for Windows (v0.10.1)</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="https://github.com/PratyushRaj03/AEGIS/releases/download/v0.10.1/AEGIS-v0.10.1-source.zip"><strong>Source Code (.zip)</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="https://github.com/PratyushRaj03/AEGIS/releases/tag/v0.10.1"><strong>Release Notes (v0.10.1)</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="#screenshots"><strong>Screenshots</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="./CHECKSUMS.txt"><strong>Checksums</strong></a>
</p>

---

## Screenshots

Explore the workstation across 8 native desktop captures (`1440 x 900`) rendered with sample investigation data.

<table>
  <tr>
    <td width="50%" align="center">
      <a href="./screenshots/command_center.png"><img src="./screenshots/command_center.png" alt="AEGIS Command Center dashboard" width="100%" /></a>
      <p><strong>Command Center</strong><br/><sub>SQLite health, telemetry volume, ML status, agent roster summary, behavioral rules, and risk trajectory.</sub></p>
    </td>
    <td width="50%" align="center">
      <a href="./screenshots/network_monitor.png"><img src="./screenshots/network_monitor.png" alt="AEGIS Network Monitor telemetry view" width="100%" /></a>
      <p><strong>Network Monitor</strong><br/><sub>PCAP/PCAPNG/CSV ingestion, bidirectional flow charts, dataset explorer, and authorized Npcap live monitor.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="./screenshots/threat_detection.png"><img src="./screenshots/threat_detection.png" alt="AEGIS Threat Detection predictions and rules" width="100%" /></a>
      <p><strong>Threat Detection</strong><br/><sub>SHA-256 verified ML scoring, feature drivers, behavioral rule hits, and explicit hypothesis warnings.</sub></p>
    </td>
    <td width="50%" align="center">
      <a href="./screenshots/investigation_lab.png"><img src="./screenshots/investigation_lab.png" alt="AEGIS Investigation Lab LangGraph orchestration" width="100%" /></a>
      <p><strong>Investigation Lab</strong><br/><sub>LangGraph supervisor routing, step trace, correlated timeline, contradiction checks, and case handoff.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="./screenshots/threat_intelligence.png"><img src="./screenshots/threat_intelligence.png" alt="AEGIS Threat Intelligence feeds and IOC cache" width="100%" /></a>
      <p><strong>Threat Intelligence</strong><br/><sub>CISA KEV, URLhaus, ThreatFox, and Feodo Tracker parsers with local SQLite caching and opt-in updates.</sub></p>
    </td>
    <td width="50%" align="center">
      <a href="./screenshots/ai_agents.png"><img src="./screenshots/ai_agents.png" alt="AEGIS Six AI Agents workbench" width="100%" /></a>
      <p><strong>AI Agents</strong><br/><sub>Six specialized defensive agents with structured parameters, traceable evidence, and offline deterministic fallback.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="./screenshots/incident_reports.png"><img src="./screenshots/incident_reports.png" alt="AEGIS Incident Reports and lifecycle" width="100%" /></a>
      <p><strong>Incident Reports</strong><br/><sub>Suspected vs Confirmed lifecycle, checklists, milestones, priority risk scores, and PDF/JSON exports.</sub></p>
    </td>
    <td width="50%" align="center">
      <a href="./screenshots/model_laboratory.png"><img src="./screenshots/model_laboratory.png" alt="AEGIS Model Laboratory calibration and drift" width="100%" /></a>
      <p><strong>Model Laboratory</strong><br/><sub>Leakage-safe training, holdout calibration, KS/PSI drift checks, cross-dataset audit, and model promotion.</sub></p>
    </td>
  </tr>
</table>

---

## About the Project

Modern security investigations often require juggling disconnected packet scripts, ML notebooks, log viewers, and external consoles. **AEGIS** unifies the workflow locally on Windows while keeping strict separation between statistical detection signals and human-confirmed incidents:

- **Header-Only Telemetry Ingestion:** Parses `.pcap`, `.pcapng`, and CICIDS2017/UNSW-NB15 `.csv` captures into standardized 24-feature bidirectional flows (`aegis.flow.v1`) without saving raw application payloads.
- **Verified Built-in ML & Drift Auditing:** Ships with seven SHA-256 validated Scikit-learn models alongside holdout Platt calibration, KS/PSI drift detection, cross-dataset evaluation, and explicit `RestrictedModelUnpickler` deserialization.
- **Cached Public Threat Intelligence:** Parses `CISA KEV`, `URLhaus`, `ThreatFox`, and `Feodo Tracker` feeds into a local SQLite cache (`IPv4`, `IPv6`, `domain`, `url`, `hash`, `cve`), keeping external fetching strictly opt-in.
- **Six Specialized AI Agents & LangGraph:** Coordinates **Network Monitoring Agent**, **Threat Detection Agent**, **Log Analysis Agent**, **Threat Intelligence Agent**, **Investigation Agent**, and **Incident Response Agent** over a shared blackboard with deterministic offline fallback and optional local Ollama support.
- **Analyst-Controlled Incident Lifecycle:** Separates `Suspected` vs `Confirmed` incidents, weighted 0 to 100 risk scores, checklists, evidence review status, and redacted ReportLab PDF / JSON / ZIP case exports.

---

## Security & Known Limitations

- **No Automatic Capture or Promiscuous Mode:** Background capture (`ALLOW_AUTOMATIC_CAPTURE = False`) and promiscuous capture (`ALLOW_DEFAULT_PROMISCUOUS = False`) remain disabled by default; live Npcap capture requires explicit operator authorization and BPF allowlist validation.
- **Unsigned Windows Binaries:** `AEGIS_Setup_0.10.1.exe` and `AEGIS.exe` are currently unsigned, so Windows SmartScreen may display an *Unknown publisher* prompt until signed. Always verify [CHECKSUMS.txt](./CHECKSUMS.txt) first.
- **Npcap & Network Boundaries:** Live NIC capture requires a compatible Windows Npcap driver (`sc.exe query npcap`) validated on the target interface; offline `.pcap`/`.csv`/replay workflows operate without Npcap.
- **Access Controls:** User data under `%LOCALAPPDATA%\AEGIS` (`aegis.db`, models, exported reports) relies on Windows user-profile NTFS ACLs rather than SQLCipher disk encryption.

---

## Download AEGIS for Windows (`v0.10.1`)

| Property | Value |
| :--- | :--- |
| **Installer** | `AEGIS_Setup_0.10.1.exe` |
| **Version** | `0.10.1` (Windows 10 / 11 x64 Per-User Inno Setup 6) |
| **Size** | `106.41 MB` (`111,577,075` bytes) |
| **Direct Download** | [Download AEGIS_Setup_0.10.1.exe](https://github.com/PratyushRaj03/AEGIS/releases/download/v0.10.1/AEGIS_Setup_0.10.1.exe) |
| **Source Code Archive** | [Download AEGIS-v0.10.1-source.zip](https://github.com/PratyushRaj03/AEGIS/releases/download/v0.10.1/AEGIS-v0.10.1-source.zip) (`3.84 MB` / `4,026,356` bytes) |
| **Release Notes** | [GitHub Release v0.10.1](https://github.com/PratyushRaj03/AEGIS/releases/tag/v0.10.1) · [CHANGELOG.md](./CHANGELOG.md) |
| **Installer SHA-256** | `bf5da21d790003ecb511b9957ec82918d1bbab4580dcffdcbbe89453fba5f9fc` |
| **Source ZIP SHA-256** | `e50e06f77b4c8039b910cc79111317fa5ef74853c65ac14b749ccb5d0e3614b4` |

### Verifying Installer Checksum

```powershell
Get-FileHash .\AEGIS_Setup_0.10.1.exe -Algorithm SHA256
```

### What's New in `v0.10.1`
- Restored true `npcap_live` adapter detection & session state transitions (`IDLE -> STARTING -> RUNNING -> PAUSED -> RUNNING -> STOPPING -> STOPPED`) prioritizing active physical Wi-Fi/Ethernet NICs ahead of virtual miniports and offline replay.
- Added per-database inter-process initialization locking (`<db>.init.lock`) + `is_initialized` fail-closed invariant preventing concurrent startup `table already exists` races.
- Improved single-class supervised training error clarity (e.g., benign-only `Monday-WorkingHours.pcap_ISCX.csv`) and bundled `scapy.arch.windows` hidden imports verified in `--self-check`.

---

## Technology Stack & Source Archive

- **Desktop & UI:** Python `3.13`, PySide6 `6.12`, PyQtGraph `0.14` (Liquid Glass dark theme)
- **Telemetry & ML:** Scapy `2.8`, Pandas `3.1`, NumPy `2.5`, Scikit-learn `1.10`, SciPy `1.18`
- **Orchestration & Persistence:** LangGraph `1.3`, SQLite WAL + SQLAlchemy `2.1`, ReportLab `5.1`, Pydantic `2.14`
- **Testing & Build:** Pytest `9.2`, Ruff `0.17`, PyInstaller `6.22`, Inno Setup 6

Download the complete source archive from the `v0.10.1` release to inspect or run locally from source:

```powershell
# Download https://github.com/PratyushRaj03/AEGIS/releases/download/v0.10.1/AEGIS-v0.10.1-source.zip
Expand-Archive .\AEGIS-v0.10.1-source.zip -DestinationPath .\AEGIS-src
cd .\AEGIS-src\AEGIS-0.10.1
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python run.py
```

- **Official Website:** https://aegis-website-blush.vercel.app
- **Releases & Notes:** [GitHub Release v0.10.1](https://github.com/PratyushRaj03/AEGIS/releases/tag/v0.10.1) · [CHANGELOG.md](./CHANGELOG.md) · [CHECKSUMS.txt](./CHECKSUMS.txt) · [Issue Tracker](https://github.com/PratyushRaj03/AEGIS/issues)
