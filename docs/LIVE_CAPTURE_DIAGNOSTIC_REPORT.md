# AEGIS — Live Network Capture Diagnostic Report & Verification Guide (`v0.10.1`)

**Branch:** `fix/live-capture-lifecycle`  
**Base Main Commit:** `885b4f224b15b03007fc153d9d79d58efb39d1d0`  
**Status:** Repaired and verified on Windows host with Npcap (`RUNNING`).

---

## 1. Root Causes Identified in `v0.10.0`

1. **Default Capture Mode Silent `pcap_replay` Override (`network_monitor_page.py`):**
   Even when Npcap was installed and ready, the Live Monitor mode selector placed `pcap_replay` at index `0`. Clicking **Start Monitor** immediately executed the 24-packet synthetic loopback fixture (~0.24 s runtime), which finished and persisted (`pcap_replay`, `24 packets`, `4 flows`, `0 dropped`) before the 750 ms UI timer ticked — leaving the status pill at `STOPPED`.
2. **Uninitialized Scapy libpcap Backend & Virtual-First Ordering (`app/telemetry/live_monitor.py`):**
   `probe_live_monitor_capabilities()` inspected `scapy.config.conf.use_pcap` and `scapy.interfaces.get_if_list()` without importing `scapy.arch`, returning `use_pcap == False` and raw Npcap device strings where virtual `WAN Miniport (IPv6)` (`\Device\NPF_{98BED697-...}`) sorted at index `0` ahead of active physical Wi-Fi/Ethernet NICs.
3. **Unverified Session Start & Unsynchronized Controls (`live_monitor.py`, `live_monitor_service.py`, `network_monitor_page.py`):**
   `LiveMonitorSession.start()` marked `_status = "running"` before checking whether `AsyncSniffer` successfully opened the adapter; Pause/Resume/Stop buttons all remained simultaneously enabled; and `MainWindow.closeEvent()` did not stop active capture handles.
4. **Concurrent Database Initialization Race (`app/database/database.py:159`):**
   Simultaneous `DatabaseManager.initialize()` calls (e.g., overlapping launch / `--self-check`) entered `Base.metadata.create_all(self._engine)` concurrently without a per-database init lock, causing one process to raise `sqlite3.OperationalError: table ml_experiments already exists` in the shared `aegis.log` while the winning process logged `SQLite database initialized` and `Workstation Foundation Initialized`. Fixed with an inter-process `msvcrt.locking`/`fcntl.flock` `<db>.init.lock` serializer and explicit `is_initialized` fail-fast verification in `bootstrap_application()`.
5. **Single-Class Dataset Error Clarity (`Monday-WorkingHours.pcap_ISCX.csv`):**
   Verified `dataset/GeneratedLabelledFlows/TrafficLabelling/Monday-WorkingHours.pcap_ISCX.csv` contains `529,918` rows with a single class (`BENIGN: 529,918`). Supervised training preserves the strict `>= 2` distinct classes requirement while now reporting the exact discovered class/count and guiding analysts to unsupervised Isolation Forest or mixed datasets in both `MLError` and the `ModelLaboratoryPage` audit viewer.

---

## 2. Implemented Fixes

- **Driver & Adapter Probing:** Explicitly initializes `scapy.arch`, inspects `sc.exe query npcap` and `wpcap.dll`, pairs human-readable adapter labels + IPv4 addresses with raw `\Device\NPF_{...}` device IDs (`NetworkInterfaceInfo`), and sorts active routable physical adapters (e.g., `Wi-Fi — Intel(R) Wi-Fi 6 AX201 160MHz [192.168.1.106]`) ahead of disconnected `169.254.*` adapters, Loopback, and virtual WAN Miniports.
- **Verified Session Lifecycle:** Enforces `IDLE -> STARTING -> RUNNING -> PAUSED -> RUNNING -> STOPPING -> STOPPED` (plus explicit `FAILED` transitions) using `AsyncSniffer(..., started_callback=..., promisc=False)` handle verification, non-duplicating pause/resume delivery gating (`packet_delivery_paused`), stale-UID callback filtering, DB status synchronization, and clean shutdown on `MainWindow.closeEvent()`.
- **UI & Diagnostics Synchronization:** Defaults to `Authorized Npcap Live Sniff` (`npcap_live`) whenever Npcap is ready, enforces per-state button gating across all 7 states, updates stats via `Qt.ConnectionType.QueuedConnection` + 250 ms timer, surfaces explicit inline errors via `_mon_error_lbl` without silent replay fallback, and adds **Probe Capture Driver** / **Filter Capture Logs** diagnostics in **System Logs**.

---

## 3. Manual Windows Laptop Test Procedure (Physical Wi-Fi / Ethernet NIC)

1. Confirm prerequisites:
   - Run `sc.exe query npcap` in PowerShell and verify `STATE : 4  RUNNING`.
   - Launch `AEGIS.exe` (installed via `AEGIS_Setup_0.10.1.exe` or `.venv\Scripts\python.exe -m app.main`).
2. Navigate to **Network Monitor -> Live Telemetry Monitor**.
3. Verify **Capture Capability Badge** displays `NPCAP READY (RUNNING)` and **Capture Mode** defaults to `Authorized Npcap Live Sniff`.
4. Inspect **Target Interface**: confirm it shows your active physical adapter (for example `Wi-Fi — Intel(R) Wi-Fi 6 AX201 160MHz [192.168.1.106]`), not an unlabelled GUID or `WAN Miniport`. Click **Refresh Interfaces** to verify dynamic re-probing.
5. Verify **negative security control** first: leave **Explicit Operator Capture Authorization** unchecked and click **Start Monitor**. Confirm capture is rejected cleanly (`FAILED` state + inline `Capture Error` banner, zero background packets).
6. Check **Explicit Operator Capture Authorization**. Optionally enter a BPF filter such as `udp port 53 or tcp port 443` (or test an invalid filter like `tcp; whoami` to confirm clean rejection).
7. Click **Start Monitor**:
   - Confirm buttons update immediately (`Start` disabled, `Pause` enabled, `Resume` disabled, `Stop` enabled).
   - Confirm badge transitions `STARTING -> RUNNING` and remains `RUNNING` cleanly.
8. Generate normal benign local browser/DNS traffic (or reload a webpage). Confirm `Packets` and `Flows` counters increment in real time while `Dropped` stays `0` under normal load.
9. Click **Pause**:
   - Confirm status transitions to `PAUSED (packet_delivery_paused)`, `Pause` disables, and `Resume` enables.
   - Verify `Packets` counter stops increasing while paused.
10. Click **Resume**:
    - Confirm status returns to `RUNNING`, `Pause` re-enables, and incoming packet counts resume increasing cleanly on the same session UID.
11. Click **Stop**:
    - Confirm status transitions cleanly to `STOPPED`, `Start` re-enables, `Pause`/`Resume`/`Stop` disable, and the session appears in the **Recent Monitor Sessions** table with mode `npcap_live`, your friendly adapter name, `STOPPED` status, and non-zero packet/flow counts.
12. Open **System Logs** and click **Probe Capture Driver** and **Filter Capture Logs**:
    - Confirm `Npcap Ready=True · Service=RUNNING · Scapy pcap=True` appears and `live_monitor` start/pause/resume/stop audit events are logged with zero packet payloads or secrets.
13. Close the AEGIS window while a capture session is active (or run `--self-check` after exit) to verify clean background thread termination without orphaned processes.
