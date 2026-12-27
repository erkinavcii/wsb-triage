# SafeBox / wsb-triage

[![tests](https://github.com/erkinavcii/wsb-triage/actions/workflows/tests.yml/badge.svg)](https://github.com/erkinavcii/wsb-triage/actions/workflows/tests.yml)

> **A private, local malware sandbox for Windows: check a file or link before you run it, without uploading it anywhere.**

[Türkçe dökümantasyon için buraya bakın (README.tr.md)](README.tr.md)

Public sandboxes are great, but they keep what you upload, and you cannot send them a company file, a customer's installer or anything private. SafeBox runs the same kind of analysis on your own PC: it opens the file or link inside a disposable **Windows Sandbox**, watches what it does, and gives you a **1–10 verdict with the reasons**, a report and IOCs. Online lookups (VirusTotal, MalwareBazaar, Hybrid Analysis and others) are optional; without an API key nothing about the file leaves your PC, and with a key only hashes are looked up. Uploading programs VirusTotal has never seen is a separate switch that is **off by default**.

| | Public online sandboxes | SafeBox |
|---|---|---|
| Where the sample goes | Their servers, often shared with others | Stays on your PC (optional hash lookups or upload) |
| Cost and limits | Free tiers with queues and quotas | Free, MIT licensed, no quota |
| What you need | A browser | Windows 10/11 Pro, Enterprise or Education with Windows Sandbox |
| Output | Score, behavior, network, IOCs | Score 1–10 with ATT&CK tags, behavior, network, HTTPS contents, memory YARA, family / C2 config, Markdown / HTML / JSON report, CSV / STIX 2.1 IOCs |

**Quick start:** `git clone` → `pip install -r requirements.txt` → double-click `Baslat.bat` (details in [Installation](#installation--quick-start)). The panel is in **English and Turkish**.

SafeBox is a triage aid: a clean result lowers the risk but is not a guarantee (see [Security Model](#security-model--guidelines) and [SECURITY.md](SECURITY.md)).

![SafeBox analysis result: verdict, score and red findings](static/screenshot.png)

<table>
  <tr>
    <td width="33%"><img src="docs/screenshots/wizard-profile.png" alt="New analysis wizard: profile selection" /></td>
    <td width="33%"><img src="docs/screenshots/wizard-summary.png" alt="New analysis wizard: review before starting" /></td>
    <td width="33%"><img src="docs/screenshots/result-files.png" alt="Result: files sorted by risk" /></td>
  </tr>
  <tr>
    <td align="center"><sub>Step 2: ready-made profiles</sub></td>
    <td align="center"><sub>Step 4: review and warnings before starting</sub></td>
    <td align="center"><sub>Result: files filtered by risk</sub></td>
  </tr>
</table>

A new analysis is a four-step wizard: pick the source (file, folder, archive or link), pick a profile (Standard, Large installer, Suspicious file, Offline, Static only) and who advances the installer, adjust grouped settings if needed, then review and start. Results are split into paginated Summary, Behavior, Network, Files, Intel, Screen and Log tabs. The Web UI supports live **English / Turkish (`EN / TR`)** switching from the top bar (defaulting automatically to your browser locale).

---

## Key Features

- **Isolated One-Click Windows Sandbox Analysis:**
  - Automated `.wsb` provisioning with strictly hardened configurations (vGPU, clipboard, audio, printer, and camera redirections disabled).
  - Samples and tools mapped strictly **Read-Only** (`C:\Analysis\input`, `C:\Analysis\tools`); only output is writable (`C:\Analysis\output`).
  - Configurable sandbox RAM allocation (2 GB up to 16 GB).
  - Automated LAN blocking firewall inside the sandbox: keeps internet access active for C2 observation while protecting local home/office subnets and host endpoints.
  - Optional **simulated user interaction** (gentle cursor movement and UI Automation clicks scoped strictly to the sample's process tree) to bypass idle evasion or advance installer prompts. The monitor runs with the invariant culture, so button and path matching behaves the same on every Windows language (on Turkish Windows "Install" did not match "install"). Buttons that a setup window draws itself are read from the picture with Windows' own OCR.
  - **Who advances the installer:** SafeBox (auto-clicks) or you: the sandbox window comes to the front, nothing is clicked for you, and **"I finished the install"** ends the run two minutes later (so the installed program's first start is still recorded). Either way, a setup window still waiting for an answer (Next / Install / I agree) or still copying when the time runs out marks the result **incomplete ("setup not finished")**, with the window and its buttons named, instead of letting a half-run installer read as clean.
  - **Honeyfiles:** decoy browser profiles, wallet and document files; reading or encrypting them is a red finding.
  - **Offline mode with FakeNet:** internet off, a fake DNS / HTTP / HTTPS server inside the sandbox records every address the sample tries to reach and what it asks for. HTTPS answers use a certificate made for each name, trusted only in that sandbox.
  - **Web pages, PDFs and shortcut types** (`.html`, `.svg`, `.pdf`, `.mht`, `.url`, `.chm`, `.cpl`, `.msc`) are opened too when the sample has no program in it. A page that saves a file or starts a program is a red finding.
  - Optional **standard-user run** to surface privilege-escalation attempts, and an optional **VirtualBox** backend (network isolation + clean snapshot from the UI) for samples that detect Windows Sandbox.
- **Link (URL) Analysis:**
  - A link is never opened on the host. Edge opens it inside the sandbox with its own profile (no SmartScreen or download prompts), with internet and HTTPS decryption on.
  - The redirect chain is recorded, a VirusTotal URL report is looked up (the address only), and every file it downloads is copied out encoded and analyzed on the host without being run. Edge starting a non-Edge program is a red finding.
  - Optional **run the download** (off by default): once the download finishes, the first runnable file (`.exe`, `.msi`, script) is started the way a user would open it and joins the sample's process tree; installer buttons are clicked only in that program's windows, never in web pages.
- **HTTPS Decryption (optional):**
  - `mitmproxy` runs inside the sandbox with its CA trusted (system store plus `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`, QUIC blocked) and logs method, full URL, status, sizes and the first 1 KB sent. Data sent to abused services (Telegram, Discord webhooks, paste sites) is red.
- **Deep Live Behavioral Monitoring & Attribution:**
  - Background network packet capture (`pktmon` / `.pcapng`) with configurable per-packet snaplen/size cap.
  - **Periodic desktop screenshots** captured inside the sandbox, strictly validated (`PNG + IHDR` header check, non-symlink, size-capped) before rendering in the UI.
  - Process creation tree (`Win32_ProcessStartTrace`), command-line tracing, and suspicious parameter flags (hidden/encoded PowerShell, bypasses).
  - **TLS client fingerprints** (JA4 / JA3) per program when HTTPS decryption is off. Put a list such as abuse.ch SSLBL's JA3 CSV at `rules/tls_fingerprints.csv` to have known ones named.
  - **Process-to-network attribution:** correlates `tshark`-extracted DNS answers, TLS SNI, and HTTP endpoints with in-sandbox socket/DNS state to identify which process initiated each connection.
  - Persistence inspection (Services, Device Drivers, Scheduled Tasks, Run/RunOnce keys, Startup folder, IFEO and about 20 little-known autostart places) and tamper detection (Defender, `hosts`, firewall, UAC, root certificates, new users, remote desktop, proxy, forced browser extensions). A validly signed program's own service is a note with the signer's name, not a red finding.
  - **Remote access tools** (ScreenConnect, AnyDesk, Atera, NetSupport...) installed from inside another file are red.
  - **PowerShell script blocks (event 4104):** ScriptBlockLogging is enabled before the baseline; blocks from the sample's PowerShell processes are reassembled and analyzed as decoded code (`-EncodedCommand` / base64 layers arrive as plain text).
- **Dropped Files, Memory & Malware Family / C2 Config:**
  - Executables and scripts the sample drops (unsigned, suspicious locations first) are copied out XOR-encoded and get the same static analysis, signature, YARA and config extraction on the host, never run. A file the host antivirus removes is reported red.
  - **Memory dumps:** private and executable memory of the sample's processes (an early dump after 6 s, since stealers exit fast, and one at the end) is scanned with YARA in RAM and then deleted. The code of Windows' own DLLs is left out (its API names matched our rules and made the official 7-Zip installer red), and a clean `explorer.exe` is dumped before the sample starts: a rule that matches it with the same strings is environment noise, a note instead of a red finding.
  - **Family and C2 config extraction** with [CAPE parsers](https://github.com/CAPESandbox/CAPE-parsers) (66 families) on the riskiest files and on carved PE images from the memory dumps. Runs in a separate process and environment; config addresses become C2 IOCs.
- **Capabilities & Hidden Strings (capa / FLOSS, optional):**
  - Mandiant's [capa](https://github.com/mandiant/capa) lists what the riskiest unsigned programs can do, and [FLOSS](https://github.com/mandiant/flare-floss) recovers the strings they only build at run time; both run next to the sandbox and never execute the file.
  - A capability alone is never red (notepad.exe has 30+). Only a few groups (injection, credential collection, keylogging, VM detection, persistence, C2) are carried into the verdict as notes; a capa malware-family rule or a C2 address hidden in FLOSS strings is red.
- **Verdict, Score & MITRE ATT&CK:**
  - Red / review / clean verdict with a **1–10 score** (10 = known malware, "incomplete" when a check did not run) and findings mapped to **ATT&CK techniques** with evidence.
  - **Combined rules** that need evidence of different kinds before they fire: credential access + data sent out, download + running an unsigned dropped program, autostart of a dropped program, a bare .NET tool (RegAsm, MSBuild...) started and then talking to the network, evasion ability + a sandbox run where nothing happened, an address the file hid being contacted, decoy files changed + recovery disabled.
  - **Process tree** of the sample in the panel and the report.
- **Multi-Source Threat Intel:**
  - Dropped executables are hashed inside the sandbox and looked up on VirusTotal without uploading them.
  - Optional **MalwareBazaar, Hybrid Analysis & Triage (tria.ge)** hash-only enrichment (available automatically as a backup when VirusTotal has no key or hits quota, or per file on demand).
- **Static PE, Installer Unpacking & YARA Triage:**
  - Recursive archive decompression and safe **installer payload unpacking** (NSIS, MSI, CAB, SFX under size guards) to triage embedded binaries prior to execution.
  - **YARA scanning** (`rules/safebox_builtin.yar`) using `yara-python` (installed via `requirements.txt`); without it, a built-in fallback runs simple rules only and lists the ones it skips.
  - **Documents and small files:** Office and Excel 4.0 macros, DDE, remote templates, RTF and OneNote attachments, PDF actions, HTML / SVG smuggling, fake "press Win+R" pages, `.url` / `.rdp` / `.iqy` files, encoded scripts and padded shortcuts.
  - **E-mails (`.eml`, `.msg`):** attachments are saved and analyzed like any other file, and can run in the sandbox; forged senders and links that do not go where they say are noted.
  - **Patched file against its original:** which bytes and functions a crack changed, and whether it only switches off a check or also adds code, a section or a DLL. .NET programs are compared method by method. Automatic when the package holds the original; otherwise pick it with the button on the file.
  - Authenticode digital signature validation (valid, broken/mismatched, or unsigned), PE header entropy analysis, section anomalies, anti-analysis API heuristics, and infostealer/C2 string matching.
- **Reporting, IOC Export & Run Comparison:**
  - Generates structured Markdown (`report.md`), clean standalone HTML (`report.html`), and machine-readable JSON (`state.json`).
  - One-click **IOC Export** in **CSV** (spreadsheet-safe) and **STIX 2.1 Bundle** formats (`/api/jobs/{case_id}/iocs`).
  - **Run Comparison (Diff):** side-by-side comparison between a baseline/official build and a suspect/cracked build (`/api/compare`), highlighting modified hashes, broken signatures, what a patch changed inside each program file, new YARA/static findings, persistence diffs, and extra external domains/IPs.
- **Workflow & Host Integration:**
  - Real-time **Download Folder Watcher** with baseline diffing, stable-size debouncing, and automated triage.
  - Optional **Windows Desktop Notification** upon job completion and **Explorer Right-Click Context Menu** (`HKCU`, reversible from the UI header) backed by `enqueue.py`.
- **Hardened Local Security:**
  - Bound strictly to `127.0.0.1`, DNS rebinding protection, CSRF prevention (`Sec-Fetch-Site` & `Origin`), strict Content-Security-Policy (`script-src 'self'; style-src 'self'`), and startup secret API token validation (`X-SafeBox-Token` / `HttpOnly` cookie) across all `/api/*` endpoints.

---

## Architecture Overview

```
                      +---------------------------------------+
                      |       SafeBox Host Web UI (8765)      |
                      |    FastAPI + Static CSS + Strict CSP  |
                      +-------------------+-------------------+
                                          |
                        +-----------------+-----------------+
                        |                                   |
              [Static & Intel Stage]             [Windows Sandbox Stage]
                        |                                   |
            - 7-Zip archive & installer       - Provision hardened .wsb (RAM config)
              unpack (NSIS/MSI/CAB/SFX)       - Map input/tools (read-only)
            - Authenticode & PE heuristics    - File: run sample, fake cursor / UIA
            - YARA rules (builtin/yara-py)    - Link: open URL in Edge, save downloads
            - CAPE family / C2 config         - pktmon, optional mitmproxy / FakeNet
            - VT / MalwareBazaar / HA hash    - PowerShell 4104, memory dumps, drops
                        |                                   |
                        +-----------------+-----------------+
                                          |
                   [Verdict 1-10 + ATT&CK, Report, IOCs & Diff Engine]
                       (Markdown, HTML, JSON, CSV & STIX 2.1)
```

---

## Prerequisites

1. **Windows 10 / 11 Pro, Enterprise, or Education** (with Windows Sandbox enabled).
   - *Can be enabled directly from the UI panel or via PowerShell:*
     ```powershell
     Enable-WindowsOptionalFeature -Online -FeatureName 'Containers-DisposableClientVM' -All
     ```
2. **Python 3.10+**
3. **7-Zip (25.01+)** installed for archive decompression: [7-zip.org](https://www.7-zip.org)
4. *(Recommended)* **Wireshark / tshark** for network capture dissection: [wireshark.org](https://www.wireshark.org)
5. *(Optional)* **Sysinternals Procmon64.exe** placed in `sandbox/` directory for full event logging.
6. *(Optional)* Tools kept outside the repository under `%LOCALAPPDATA%\SafeBox\` (without them the step is skipped and the panel says so):
   - `extractor-venv\` (a Python 3.13 venv with `CAPE-parsers`) and `cape-rules\` (CAPE family YARA rules, GPLv3) for family / C2 config extraction.
   - `mitmproxy\mitmdump.exe` for HTTPS decryption (SHA-256 pinned, only ever run inside the sandbox).
   - `flare\capa.exe` (capa v10.0.0) and `flare\floss.exe` (FLOSS v3.2.0), the standalone Windows builds from Mandiant's GitHub releases (SHA-256 pinned; they read files on the host, they never run them).

---

## Installation & Quick Start

1. Clone the repository:
   ```cmd
   git clone https://github.com/erkinavcii/wsb-triage.git
   cd wsb-triage
   ```

2. Install dependencies:
   ```cmd
   pip install -r requirements.txt
   ```

3. Launch SafeBox:
   - Double-click **`Baslat.bat`** (automatically handles the session token and opens the browser), or run:
     ```cmd
     python app.py
     ```
   - Open the printed authenticated URL (`http://127.0.0.1:8765/?token=...`) or paste the session token shown in console (`%LOCALAPPDATA%\SafeBox\session.token`) into the browser prompt.

---

## Running Automated Tests

SafeBox includes an automated unit and API test suite covering archive and installer unpacking, YARA scanning, VirusTotal/MalwareBazaar/Hybrid Analysis lookup and throttling, output quarantine & screenshot validation, IOC export (CSV/STIX 2.1), run comparison diffs, sandbox option/context-menu handling, EN/TR i18n parity, and CSP/token security:

```cmd
pip install -r requirements-dev.txt
pytest
```

---

## Security Model & Guidelines

- **Untrusted Sandbox Output:** Files generated inside `cases/<case_id>/output/` during execution are treated as untrusted. Non-standard files are quarantined (`.quarantine` with `ZoneId=3`); links are never followed and a sample that floods the folder ends the run. The monitor seals its result with a one-time key, so a result written by the sample is noticed (a sample that digs the key out of the monitor's memory could still forge one).
- **Privacy First:** Files are never uploaded unless you turn it on for that analysis or press upload on a single file; by default only SHA-256 hash lookups are performed. Automatic watcher analyses never upload.
- **Safety Disclaimer:** SafeBox assists in identifying malicious patterns and behaviors. A clean verdict significantly reduces risk but does not guarantee an executable is completely benign.

---

## Contributing

Issues, wrong-verdict reports (with the SHA-256, never the sample) and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Security problems: [SECURITY.md](SECURITY.md).

---

## License

MIT License. See [LICENSE](LICENSE) for details.
