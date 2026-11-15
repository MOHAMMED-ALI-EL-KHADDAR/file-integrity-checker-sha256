# File Integrity Checker (SHA-256)

A CLI File Integrity Monitoring (FIM) tool. It records SHA-256 digests of a file or directory tree in a JSON baseline, optionally signs that baseline with HMAC-SHA256, and later reports which files were **modified**, **added**, **deleted** or **unreadable**.

- Python 3.10+
- Only third-party dependency: [`rich`](https://github.com/Textualize/rich)
- Standard library: `hashlib`, `hmac`, `json`, `pathlib`, `getpass`, `argparse`

## Install

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

```bash
# 1. Create a baseline (unsigned)
python main.py init /var/www/site -o baseline.json

# 2. Create a SIGNED baseline (prompts for a passphrase with getpass)
python main.py init /var/www/site -o baseline.json --sign

# 3. Verify
python main.py verify /var/www/site -b baseline.json

# 4. Verify and refuse any baseline that is not signed (recommended when signing)
python main.py verify /var/www/site -b baseline.json --require-signed

# Single file
python main.py init /etc/passwd -o passwd.json --sign
python main.py verify /etc/passwd -b passwd.json --require-signed

# Custom exclusions (repeatable). Defaults: .git, __pycache__, .venv, *.tmp
python main.py init . -e node_modules -e '*.log' -e 'build/cache'
python main.py init . --no-default-excludes

# Also list files that passed
python main.py verify . -b baseline.json --show-unchanged
```

### Commands and options

| Command | Option | Purpose |
|---|---|---|
| `init TARGET` | `-o, --output` | Baseline path (default `fim_baseline.json`) |
| | `-e, --exclude PATTERN` | Glob to ignore; matched against the entry name and the relative POSIX path |
| | `--no-default-excludes` | Disable the default exclusion list |
| | `--sign` | Sign the baseline with HMAC-SHA256 (passphrase prompt, entered twice) |
| | `--force` | Overwrite an existing baseline |
| `verify TARGET` | `-b, --baseline` | Baseline to compare against |
| | `--require-signed` | Fail if the baseline has no signature |
| | `--show-unchanged` | Include verified files in the table |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | All files verified |
| `1` | Drift detected (modified / added / deleted / unreadable) |
| `2` | Error: bad arguments, I/O failure, malformed baseline, **failed HMAC check** |

This makes the tool usable from cron, CI or scripts: `python main.py verify ... || alert`.

### Status categories

| Status | Meaning |
|---|---|
| `VERIFIED` | File exists and its SHA-256 matches the baseline |
| `MODIFIED` | File exists but its SHA-256 differs |
| `ADDED` | File exists on disk but is not in the baseline (directory mode only) |
| `DELETED` | File is in the baseline but missing from disk |
| `UNREADABLE` | File or its parent directory could not be read (permissions, lock, I/O error) |

### Baseline format

```json
{
  "version": 1,
  "algorithm": "SHA-256",
  "created_utc": "2026-11-15T14:18:36+00:00",
  "target_name": "site",
  "target_type": "directory",
  "excludes": [".git", "__pycache__", ".venv", "*.tmp"],
  "files": {
    "index.html": {
      "sha256": "…64 hex chars…",
      "size": 1234,
      "mtime_ns": 1763216316000000000,
      "mtime_utc": "2025-11-15T14:18:36+00:00"
    }
  },
  "signature": {
    "algorithm": "HMAC-SHA256",
    "kdf": "PBKDF2-HMAC-SHA256",
    "iterations": 600000,
    "salt": "…hex…",
    "mac": "…hex…"
  }
}
```

Paths are stored with `Path.as_posix()` (forward slashes, relative to the scan root), so a baseline made on Windows can be verified on Linux and vice versa.

## Design notes

### File Integrity Monitoring principles

FIM detects unauthorized or unexpected changes by (1) recording a trusted known-good state, (2) re-measuring later, and (3) alerting on differences. Key principles:

1. **Baseline when the system is known-good.** A baseline of an already-compromised system only certifies the compromise.
2. **Protect the baseline.** If an attacker can edit the baseline, they can hide their changes. Sign it (below) and/or store it on read-only or off-host media.
3. **Always re-hash content.** Size and mtime are trivially forgeable, so this tool hashes every file on every verification. Recorded size/mtime are informational.
4. **Scope deliberately.** Exclude volatile paths (caches, logs, temp files) to limit false positives; monitor what should not change (binaries, configs, web roots).
5. **Exclusions come from the baseline.** `verify` uses the exclusion list stored in the (optionally signed) baseline, not from the command line, so exclusions cannot be used at verify time to hide changes.

FIM is a recognised control in security frameworks, e.g. NIST SP 800-53 Rev. 5 control SI-7 (Software, Firmware, and Information Integrity) — <https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final> — and PCI DSS Requirement 11.5 (change-detection mechanisms) — <https://www.pcisecuritystandards.org/document_library/>. Check the current text of those documents for exact scope; this README does not claim this tool satisfies either.

### SHA-256 and collision resistance

SHA-256 is specified in NIST FIPS 180-4 (Secure Hash Standard): <https://csrc.nist.gov/pubs/fips/180-4/upd1/final>. It outputs a 256-bit digest.

- **Collision resistance** means it should be computationally infeasible to find two different inputs with the same digest. For any ideal 256-bit hash, the generic birthday attack needs on the order of 2^128 evaluations, which is far beyond practical computation.
- For FIM, the relevant property is closer to *second-preimage resistance*: given a file, an attacker cannot craft a different file with the same digest (generic cost ≈ 2^256 for an ideal hash).
- Contrast with **SHA-1**, for which a practical collision was demonstrated in 2017 (<https://shattered.io>) and which NIST has announced it is retiring (<https://www.nist.gov/news-events/news/2022/12/nist-retires-sha-1-cryptographic-algorithm>). MD5 and SHA-1 should not be used for integrity monitoring against an adversary.
- At the time of writing I cannot confirm any practical collision or preimage attack on full SHA-256; verify the current status at <https://csrc.nist.gov/projects/hash-functions> before relying on this for your threat model.

### HMAC baseline signing

A plain hash only detects *accidental* corruption of the baseline; an attacker who can write the baseline can simply recompute it. An HMAC adds a secret key, so only someone who knows the passphrase can produce a valid signature.

- HMAC is defined in RFC 2104 (<https://www.rfc-editor.org/rfc/rfc2104>) and NIST FIPS 198-1 (<https://csrc.nist.gov/pubs/fips/198-1/final>).
- **What is signed:** the canonical JSON of the whole manifest (sorted keys, compact separators, ASCII-only) excluding the `signature` field. Any change to a hash, size, path, exclusion list or metadata invalidates the MAC.
- **Key derivation:** the passphrase is stretched with PBKDF2-HMAC-SHA256 (`hashlib.pbkdf2_hmac`) using a random 16-byte salt and 600,000 iterations, the figure recommended for PBKDF2-HMAC-SHA256 in the OWASP Password Storage Cheat Sheet (<https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html>; re-check that page, as recommendations change). Verification rejects iteration counts outside 100,000–10,000,000 so a tampered file cannot downgrade the KDF or trigger a denial of service.
- **Constant-time comparison:** MACs and file digests are compared with `hmac.compare_digest`, which Python documents as designed to resist timing analysis (<https://docs.python.org/3/library/hmac.html>).
- **Signature stripping:** an attacker could delete the `signature` block from an unsigned-looking file. Use `verify --require-signed` to make that a hard failure. Without it, `verify` prints a warning for unsigned baselines.
- **Limits:** security depends on passphrase strength; an attacker who learns the passphrase can forge baselines. The tool also does not protect `main.py` itself or the machine's integrity at verification time. Run it from trusted media for high-assurance use.

### Robustness behaviour

- **Memory:** files are read in 64 KiB chunks, so multi-GB files use constant memory.
- **Permissions / locked files:** `PermissionError` and other `OSError`s are caught per file. They are reported as `UNREADABLE` (verify) or listed under "Skipped entries" (init); the scan continues.
- **Symlinks:** never followed (avoids loops and escaping the scan root); reported as skipped. Broken symlinks are reported as `broken symlink`.
- **Special files** (FIFOs, sockets, devices) are skipped, since reading them can block.
- **The baseline file itself** is automatically excluded when it lies inside the target.
- **Atomic writes:** the baseline is written to a temp file, fsynced and renamed into place, with `0600` permissions where supported.
- **Files that change during the scan** are hashed as read; a file being written concurrently may legitimately show as `MODIFIED` on the next run.

## Tested behaviour

The following scenarios were exercised against this script on Linux with Python 3.12: baseline creation and verification; modified, added, deleted files; excluded directories/patterns; broken symlink; unreadable directory and file (as a non-root user); signed baseline; wrong passphrase; tampered signed baseline; stripped signature with `--require-signed`; single-file mode. I did not test Windows or macOS, so I cannot confirm behaviour there.

## Limitations

- Detects changes; does not prevent them or identify who made them.
- No scheduling or alerting built in; use cron / Task Scheduler with the exit codes.
- Metadata other than size and mtime (permissions, ownership, xattrs) is not tracked.
