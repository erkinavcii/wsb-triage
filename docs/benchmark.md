# Benchmark plan: SafeBox against real samples and a reference sandbox

SafeBox's tests use mocks and harmless programs. This plan measures it against real
malware and real installers, and against a public sandbox's results for the same files,
so the README can show numbers instead of claims.

`tools/benchmark.py` does the running and counting. It never opens or runs a sample
itself; it hands each path to the local SafeBox panel and reads the verdict back.

## 1. The machine

- A Windows 10/11 Pro PC or VM that you are prepared to lose, with Windows Sandbox on,
  SafeBox installed and up to date. Not your daily machine.
- Keep the samples in password-protected archives (password `infected` is the usual
  convention) so that the host's antivirus does not remove them and nothing is opened
  by accident. SafeBox opens the archive inside its own pipeline.
- Turn off the host antivirus's automatic sample submission for that folder if you do
  not want the files sent to its vendor.

## 2. The sample set

Use samples you already hold. Aim for about 40 files:

| Group | Count | Why |
|---|---|---|
| Info stealers (e.g. RedLine, Lumma, Vidar, AgentTesla) | 10 | The most common threat for people who download cracks and tools |
| Loaders / droppers | 5 | Tests dropped-file and memory-image analysis |
| RATs (e.g. AsyncRAT, Remcos, njRAT) | 5 | Tests C2 config extraction |
| Ransomware | 3 | Tests honeyfile encryption detection |
| Script-based (PowerShell, JS, VBS, macro documents) | 5 | Tests 4104 script blocks and macro detection |
| Benign installers and tools (7-Zip, VLC, Notepad++, Python, Git, a signed driver installer) | 10 | False-positive rate |
| Benign but noisy (games, launchers, cracked-looking freeware you trust) | 2 | Hard false-positive cases |

Write down the SHA-256 and family of each one. Never put the files or download links in
the repository; only hashes go into results.

## 3. Reference results

For each SHA-256, look the hash up in a public sandbox you trust (for example Triage's
public reports, searched by hash) and note its score (1–10) and family. Only look up
hashes; do not upload private files to get a reference. Leave the columns empty where
no public report exists.

## 4. The manifest

`bench\manifest.csv`:

```csv
path,password,expected,family,triage_score,triage_family,note
D:\bench\stealer01.zip,infected,malicious,Lumma,10,lumma,
D:\bench\7z2501-x64.exe,,benign,,1,,official installer
```

Check it without starting anything:

```cmd
python tools\benchmark.py bench\manifest.csv --dry-run
```

## 5. Runs

Run each configuration on the whole set. One sample at a time, five minutes each, so
plan roughly an hour per ten samples.

```cmd
python tools\benchmark.py bench\manifest.csv --out bench\online
python tools\benchmark.py bench\manifest.csv --out bench\offline --offline
python tools\benchmark.py bench\manifest.csv --out bench\https --https
```

`--vt-upload` is off by default, so unknown samples are not uploaded anywhere. Online
runs let the sample reach the internet (that is how C2 traffic is observed); the
sandbox's LAN blocking still protects the local network. Use `--offline` if that is not
acceptable on your network.

## 6. What to report

`summary.md` in each output folder has:

- detection rate on malicious samples (red, or score ≥ 7),
- false-positive rate on benign samples,
- how often the family was named correctly,
- how often SafeBox and the reference sandbox made the same malicious/clean call, and
  the average score difference.

Publish the online run's `summary.md` (it contains only shortened hashes) in
`docs/benchmark-results.md` and link it from the README's first screen. Every miss and
every false positive is worth an issue with its hash: those are the most useful
improvements.
