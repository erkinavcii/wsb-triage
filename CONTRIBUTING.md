# Contributing to SafeBox

Thanks for your interest. Bug reports, false-positive / false-negative reports,
detection rules and code are all welcome.

## Reporting a bug or a wrong verdict

Open an issue with:

- the SafeBox version or commit and your Windows build,
- what you analyzed: for a sample, its **SHA-256** and family if known. Please never
  attach a live sample or post a download link to one in an issue,
- what you expected and what SafeBox reported (the JSON or Markdown report from the
  Download menu helps; remove anything private first).

Security problems go through the private process in [SECURITY.md](SECURITY.md), not
through issues.

## Development setup

SafeBox runs on Windows 10/11 Pro, Enterprise or Education with Windows Sandbox. The
test suite also runs on Windows in CI.

```cmd
git clone https://github.com/erkinavcii/wsb-triage.git
cd wsb-triage
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
pytest -q
```

Most tests do not start a sandbox; they mock it. A change to the in-sandbox monitor
(`sandbox/Inside-Sandbox.ps1`) should also be tried once in a real Windows Sandbox,
with a harmless program first.

## Ground rules for changes

- **Never run sample-controlled content on the host.** Host code reads, hashes and
  parses files from the sandbox; it does not execute or open them. Anything under
  `cases/<case_id>/output/` is hostile input.
- **Keep the panel's security model.** No inline scripts or styles (the CSP is
  `script-src 'self'`), no new outbound calls from the browser, and every new API
  route stays behind the session token and the CSRF check.
- **Privacy:** never send a file, or anything but a hash, to an online service unless
  the user chose to upload it.
- **Tests:** add or update tests for every behavior change and keep `pytest -q` green.
  `sandbox/Inside-Sandbox.ps1` must stay ASCII-only (a test checks this, because
  Windows PowerShell reads scripts in the system code page).
- **Two languages:** the panel is English and Turkish. Add every new panel string to
  both languages in `static/i18n.js` (a test checks parity). Backend findings and
  messages are written in Turkish and translated for display through
  `static/i18n_backend_en.json`; add an English entry for each new one (a test lists
  any that are missing).
- Keep commits focused and describe *why* in the message.

## Where things are

- `pipeline.py`: the analysis stages, the job store and the download watcher.
- `verdict.py`: the verdict engine (red flags, notes, score, ATT&CK, combined rules).
- `reporting.py`: report.md / report.html, IOC collection and CSV / STIX export, job comparison.
- `addresses.py`: domain and IP classes, C2 hosts in extracted configs.
- `backend_i18n.py` and `static/i18n_backend_en.json`: English for backend texts.

`pipeline` imports the names of the last four back, so `pipeline.compute_verdict` and the like still work; new
code can import from the smaller modules directly.

## Detection rules

YARA rules live in `rules/`. A new rule should name the family or technique, include a
`description` meta field, and come with a note in the pull request on what it was
tested against (hashes, not files). Rules that match common legitimate software will
be asked to narrow down.

## License

By contributing you agree that your contribution is released under the project's
[MIT License](LICENSE).
