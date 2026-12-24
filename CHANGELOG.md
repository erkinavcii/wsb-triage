# Changelog

All notable changes to **SafeBox / wsb-triage** are documented in this file.

## [Unreleased]

### Added

- **Triage (tria.ge) as a hash lookup source:** with a free Triage API key, unknown files are looked up by SHA-256 and
  the score, family and C2 addresses of existing public analyses join the result. Nothing is uploaded. A search can
  also return an archive that merely contains the file, so only the score Triage gave to this exact hash counts.
  Score 10, or 8 and above with a named family, is a red finding; 6 to 9 without a family is a note.

### Changed

- The upload tests no longer depend on the free disk space of the machine that runs them.

## [v1.2.0] - 2026-12-15

### Added

- **Delete the extracted disc image afterwards:** a folder holding only an `.iso` / `.img` is extracted on the host
  for the sandbox (`image_root`, about 5.7 GB for a Photoshop installer). The new switch (wizard and re-run dialog,
  option `delete_image_root`, off by default) deletes it once the sandbox or VM is closed. The list of runnable files
  inside stays in the analysis record so the re-run picker still shows it; a re-run extracts the image again. Nothing
  is deleted while the sandbox is kept open or could not be closed, and only the analysis's own `image_root/<name>`
  folder is removed.
- GitHub issue forms for bugs and wrong verdicts.

### Changed

- **Uploading to VirusTotal is now off by default** (panel and API option `vt_upload`). With an API key only hashes
  are looked up; unknown programs are uploaded only when you turn the switch on for that analysis or press upload on
  a single file. Scripts that relied on the old default must send `"vt_upload": true`.

### Fixed

- **Interrupted sandbox runs keep their data:** when the sandbox window is closed, the monitor stops or the time runs
  out before the final report is written, the processes, connections and persistence changes recorded until then now
  count in the verdict and the report. The result is marked incomplete, and checks that could not run are not listed
  as clean.
- **A sandbox that opens but never starts the monitor** is reported after 5 minutes with what to do next, instead of
  waiting for the whole run time plus 15 minutes without an explanation.
- A re-run that ends early no longer shows the previous run's behavior and network results as its own.
- English reports and the English panel no longer leave these in Turkish: the sample tag (`[sample]`), the origin tags
  in front of file names (`[dropped]`, `[downloaded]`, `[PowerShell script]`), the signature field and file sizes.
- **False alarm in file analysis:** a decoy file read by a program the user opened by hand inside the sandbox (for
  example Edge reading Chrome's `Local State`) is now a note instead of a red finding, as link analysis already did
  for Edge. The reader must be outside the sample's process tree, started from the desktop (explorer.exe), installed
  under Program Files or Windows, not a new or changed executable, not a script host, and not a browser started with
  remote-control or headless switches (`--remote-debugging-port`, `--load-extension`, `--headless` and similar).
  Browser child processes, which are recorded without a path or command line, are judged by the browser that started
  them. Changes to a decoy and any other reader stay red.

## [v1.1.0] - 2026-12-14

### Added

- **English for backend texts:** findings, verdict notes, stage messages, the Markdown and HTML reports, IOC exports
  (CSV / STIX) and API error messages can now be shown in English. The backend still writes Turkish; English is
  produced at display time from `static/i18n_backend_en.json` by `backend_i18n.py` (reports, exports, errors) and the
  same engine in `static/i18n.js` (panel). Use `?lang=en` on `/api/jobs/{id}/report` and `/api/jobs/{id}/iocs`, or
  the `X-SafeBox-Lang: en` header for error messages. A test lists any new Turkish text that has no English entry.
- `SECURITY.md`, `CONTRIBUTING.md`, and `tools/benchmark.py` with `docs/benchmark.md` for measuring SafeBox against
  a set of real samples on your own Windows machine.

### Changed

- README opens with why SafeBox exists and how it differs from public online sandboxes.
- Internal design notes moved to `docs/notes/`.
- `pipeline.py` (about 5,400 lines) split without behaviour changes: the verdict engine is in `verdict.py`, reports,
  IOC export and comparison in `reporting.py`, domain/IP classes in `addresses.py`. `pipeline` re-exports every
  moved name.

## [v1.0.0] - 2026-12-13

First full public release of SafeBox (`wsb-triage`), a local, privacy-first Windows Sandbox & VirtualBox malware analysis and triage workbench.

### Highlights

- **Bilingual Web UI (`EN / TR`) & Redesigned Panel**
  - Full **English / Turkish** UI language switcher (`EN / TR` in the top bar and auth screen, persisted in `localStorage`, defaulting automatically to the browser locale) with strict CSP (`script-src 'self'; style-src 'self'`).
  - Step-by-step **4-step New Analysis wizard** (Source → Profile → Grouped Settings → Summary & Warnings) with ready-made profiles (`Standard`, `Large installer`, `Suspicious file`, `Offline`, `Static only`).
  - Tabbed, paginated analysis workspace (**Summary**, **Behavior**, **Network**, **Files**, **Intel**, **Screen**, **Log**) with dark/light theme toggle, live sandbox preview, and front/back window controls.

- **Link (URL) Analysis & Optional Download Execution**
  - Opens URLs strictly inside Windows Sandbox Edge (never on the host) with internet + HTTPS decryption forced on, recording redirect chains and VirusTotal URL lookups.
  - Extracts every downloaded file XOR-encoded to the host for static analysis, YARA, and hash intel without executing it.
  - Optional **"Also run the downloaded file"** toggle detonates the first runnable download inside the sample's process tree with auto-clicking scoped strictly to that binary's windows.

- **Deep Behavioral Analysis, Dropped Files & PowerShell 4104**
  - Captures unsigned dropped executables/scripts XOR-encoded out of the sandbox and inspects them on the host without execution (flagging host AV deletions as red).
  - Enables **PowerShell ScriptBlockLogging (Event ID 4104)** before baseline, reassembling multi-part decoded script blocks (`-EncodedCommand` / Base64 layers in cleartext) and feeding them into YARA & deobfuscation.
  - **Code ↔ Traffic address correlation:** compares URLs/domains/IPs found in static binaries/strings against live sandbox network traffic (`dormant` vs `runtime-only` hosts).
  - **Installer completion & manual-advance mode:** lets you choose between SafeBox auto-clicking or manual walkthrough (**"I finished the install"** + 2-minute post-install observation) and flags unfinished setups instead of letting stalled installers read as clean.
  - Invariant-culture matching in `Inside-Sandbox.ps1` (fixes Turkish dotted/dotless `I` matching for installer buttons and paths) and hardened honeyfile read/copy auditing (`SeSecurityPrivilege` + Event 4663).

- **Memory Scanning, Malware Family & C2 Config Extraction (CAPE)**
  - Early (6 s) and end-of-run private/executable **memory dumps** scanned in RAM with YARA and deleted immediately.
  - Excludes Windows system DLL code and compares hits against a clean pre-sample **`explorer.exe` baseline dump** so OS/environment strings are demoted from red findings to notes.
  - Optional **CAPE-parsers** integration (66 malware families) running in an isolated subprocess on high-risk files and carved PE images from memory dumps, elevating extracted C2 addresses into the verdict, report, and IOC exports.

- **Capabilities & Hidden Strings (Mandiant capa / FLOSS)**
  - Runs standalone SHA-256-pinned **capa** and **FLOSS** binaries in parallel alongside the sandbox (never executing the sample).
  - Surfaces verdict-relevant capability groups (injection, credential collection, keylogging, VM/AV evasion, persistence, C2) as notes without drowning normal installers, while flagging capa malware-family rules and hidden C2 URLs in FLOSS strings as red.

- **Optional HTTPS Decryption (mitmproxy) & Offline FakeNet**
  - SHA-256-pinned `mitmproxy` inside the sandbox decrypts outbound HTTPS requests (full URL, method, status, byte counts, first 1 KB preview) and flags exfiltration to abused services (Telegram, Discord webhooks, paste sites).
  - Offline **FakeNet** DNS/HTTP sinkhole captures every host/URI a sample tries to reach with internet disabled.

- **Verdict Engine: 1–10 Risk Score, 7 Composite Rules, Process Tree & MITRE ATT&CK**
  - Structured **1–10 risk score** with incomplete-analysis tagging and separate **Crack / license tamper** classification so expected crack scripts do not mask real malware.
  - **7 multi-evidence composite behavioral rules** (credential access + outbound exfiltration, download + execute unsigned dropped binary, dropped binary added to autostart, bare `.NET` LOLBin making network connections, evasion capability + silent sandbox run, hidden binary address contacted at runtime, honeyfile modification + recovery inhibition).
  - Interactive parent→child **Process Tree** (handling reused PIDs safely) and **MITRE ATT&CK** technique tags with evidence.

- **Multi-Source Threat Intelligence, Reporting & Diffing**
  - Parallel **VirusTotal** lookups alongside sandbox execution, plus hash-only fallback & on-demand queries for **MalwareBazaar**, **Hybrid Analysis**, **ThreatFox**, and keyless **CIRCL Hashlookup (NSRL)**.
  - Standalone HTML, Markdown, JSON reports, **CSV & STIX 2.1 IOC** exports, and side-by-side **Run Comparison** (official vs. suspect build).
  - Automated test suite with **318 passing tests** covering static analysis, unpacking, YARA, threat intel, quarantine, CSP/token security, i18n parity, and API endpoints.
