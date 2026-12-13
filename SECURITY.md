# Security Policy

SafeBox runs untrusted, often malicious, files. A bug that lets a sample (or a web
page) reach the host is the most serious kind of bug this project can have, so
reports are very welcome.

## Supported versions

Only the latest release and the `main` branch get security fixes.

| Version | Supported |
|---------|-----------|
| 1.x (latest) | Yes |
| older | No |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Include:

- what an attacker can do and from where (a sample inside the sandbox, a file on the
  host, a web page in the browser, another local user),
- the SafeBox version or commit, the Windows build, and which backend was used
  (Windows Sandbox or VirtualBox),
- steps to reproduce. Please describe a malicious sample by its SHA-256 and family
  instead of attaching it.

You can expect a first answer within 7 days. Once a fix is released, the report is
credited in `CHANGELOG.md` unless you ask otherwise.

## What counts as a vulnerability

In scope:

- **Escape from the analysis environment:** anything that lets a sample write to the
  host outside `cases/<case_id>/output/`, run code on the host, or reach the host's
  local network when LAN blocking is on.
- **Host-side parsing of sandbox output:** path traversal, symlink tricks, archive
  bombs, or crafted files in the output folder that make the host code misbehave.
  Everything a sample writes is treated as hostile.
- **Running a sample on the host:** any path where a sample, a dropped file, a carved
  memory image or an archive member is executed or opened on the host instead of
  only being read.
- **The local web panel:** bypassing the session token, the host-header check, the
  CSRF check or the Content Security Policy; cross-site scripting through sample
  names, strings, URLs, window titles or any other text that comes from a sample.
- **Leaks:** an unknown sample, or anything other than a hash, being sent to an online
  service without the user choosing to upload it.

Out of scope:

- Malware that detects the sandbox and stays quiet. That is a detection gap, not a
  vulnerability; please open a normal issue.
- A wrong verdict (a clean file marked red, or a malicious file marked clean). Please
  open a normal issue with the SHA-256.
- Weaknesses in Windows Sandbox, VirtualBox or the third-party tools themselves.
  Report those to their vendors; tell us if SafeBox should work around them.

## Safe handling

SafeBox is a triage aid, not a guarantee. Run it only on a machine you are prepared
to lose, keep Windows and Windows Sandbox up to date, and never run a sample on the
host to "check" a result.
