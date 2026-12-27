# Changelog

All notable changes to **SafeBox / wsb-triage** are documented in this file.

## [Unreleased]

The parts that run inside the sandbox are marked with (S). On every push the real monitor now watches a harmless test
program from start to verdict on GitHub's Windows machine (a job of its own, `tests/test_monitor_live.py`). The demo
package, the Chrome installer, a web page, a PDF and a setup window with self-drawn buttons are analysed there from start
to verdict too (`tests/test_monitor_scenarios.py`). These parts have not been tried in a real Windows Sandbox yet.

### Added

- **Patched file against its original:** shows which bytes and functions a crack's patch changed and what each change
  does (fixed return value, skipped or reversed check, removed call, changed text or key), and whether it only switches
  off a check or also adds something (code in empty space, a section, a DLL, a moved entry point). Runs by itself when
  the package holds the original too (`name.dll.bak`, or an intact copy with the same name), in "Compare analyses", and
  from a button on each program file. The first is a crack finding; a patch that changes the file's structure is red.
  .NET programs, which patching tools write anew, are compared method by method (`dotnet_diff.py`); one that newly starts
  programs, goes online, loads code or calls a new DLL is red.
- **Documents and small file types are looked into** (`doc_inspect.py`): Office macros, Excel 4.0 macros, DDE, remote
  templates and embedded objects, RTF, OneNote, PDF, HTML / SVG smuggling, fake "press Win+R" pages, `.url`,
  `.library-ms`, `.rdp`, `.iqy`, `.slk`, encoded scripts, `.jar`, `.chm` and shortcut padding.
- **E-mails (`.eml` and Outlook's `.msg`)** (`mail_inspect.py`): attachments are saved, analyzed and offered to the sandbox.
  An attached program, disc image or locked archive whose password is in the text is red; a forged sender, a failed SPF /
  DMARC check and a link that goes somewhere else than it says are notes.
- **A download that holds only an inner archive** (often locked, with its password in a text file) now gives the sandbox
  something to run: the archive is opened in the tool's own copy when there is no program next to it.
- **Pages, PDFs and a few shortcut types open in the sandbox (S)** when the sample has no program: `.html`, `.svg`,
  `.pdf`, `.mht` in Edge; `.url`, `.chm`, `.cpl`, `.msc` with their Windows program. A page that saves a file or starts a
  program is red.
- **More places are watched in the sandbox (S):** Windows Load / Run, HKCU Winlogon, Command Processor AutoRun, LSA
  packages, SilentProcessExit, AppCertDlls, time providers, print monitors, root certificates, new users, UAC and Defender
  policies, remote desktop, port forwarding, proxy settings and force-installed browser extensions; new files also in
  Program Files, Downloads, new folders under `C:\` and writable Windows folders.
- **Remote access tools** (ScreenConnect, AnyDesk, Atera, NetSupport and others) installed from inside another file are a
  red finding.
- **FakeNet answers HTTPS (S)** with a certificate made for each name, so requests show up with the internet off.
- **Setup buttons drawn by the program itself (S)** are read from the picture with Windows' own OCR and clicked when
  nothing else can be clicked. At most 15 clicks, never in web pages.
- **Sealed results (S):** the monitor signs `behavior.json` with a one-time key that is removed before the sample starts;
  a result the sample wrote or changed is red.
- **TLS client fingerprints (JA4 / JA3)** with the program behind them, when HTTPS decryption is off. An optional local list
  (`rules/tls_fingerprints.csv`) adds a note for known ones.
- **Triage (tria.ge) as a hash lookup source:** with a free Triage API key, unknown files are looked up by SHA-256 and
  the score, family and C2 addresses of existing public analyses join the result. Nothing is uploaded. A search can
  also return an archive that merely contains the file, so only the score Triage gave to this exact hash counts.
  Score 10, or 8 and above with a named family, is a red finding; 6 to 9 without a family is a note.

### Changed

- **A signed installer is judged more fairly:** a service or startup shortcut whose program is validly signed and
  installed under Program Files is a note with the signer's name (unless a root certificate was added too), and so is a
  port open only to the machine itself. Both used to be red.
- The case list and its search box cover the newest 300 cases instead of 30.
- The upload tests no longer depend on the free disk space of the machine that runs them.

### Fixed

- **Hostile sandbox output** could stop an analysis or fill the disk: odd JSON, links, thousands of files or a full disk
  are now handled, and links or junctions in the output folder are never followed.
- **Inner archives** with a password or that unpack to a huge size are reported as not looked into, instead of being
  skipped in silence; the outer password and common ones are tried.
- **Hidden commands were missed:** `powershell -e`, `-en`, `/EncodedCommand` and similar spellings, commands encoded in
  several layers and strings split with `+`. Addresses that only look like a trusted site (`microsoft.com.evil.example`)
  are no longer treated as trusted. Damaged program files and the middle part of very large files are looked at too.
- **Starting the program twice** overwrote the running panel's session token, deleted it on exit and marked the running
  analysis as interrupted.
- **A sandbox left open** when the server stopped is closed at the next start, only if this tool's monitor is still
  writing in it.
- Files the sample dropped or downloaded could not be previewed.
- Line breaks and backticks in names or command lines could add lines to `report.md`.
- "Mozilla/5.0" and "HTTP/1.1" in FakeNet's log put `5.0` and `1.1` into the address list.
- **Defender updating itself** during a run looked like a hijacked service and changed system files. It is a note now,
  only when the same program moves to Defender's own folder for the new version.
- The VirtualBox guest password no longer appears on a command line.
- Copying a large dropped or downloaded file out of the sandbox took minutes, and so did listing the files on a full disk;
  paths longer than 260 characters are listed now too (S).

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
