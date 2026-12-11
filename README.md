# hashhound

[![PyPI version](https://img.shields.io/pypi/v/hashhound-ai.svg)](https://pypi.org/project/hashhound-ai/)
[![CI](https://github.com/v3rm1ll1on/hashhound/actions/workflows/ci.yml/badge.svg)](https://github.com/v3rm1ll1on/hashhound/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/pypi/pyversions/hashhound-ai.svg)](https://pypi.org/project/hashhound-ai/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Fast, standalone identifier for hashes, password KDFs, authentication tickets, and leaked secrets — built for pentesting, incident response, CI/CD, and Burp Suite.

## Install

```bash
pip install hashhound-ai
```

## Quick Start

```bash
# Identify a single hash or multiple files
hashhound '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW'
hashhound dump1.txt dump2.txt --only-hashes --summary

# Extract hashes & secrets from messy logs/configs and split into Hashcat buckets
hashhound -f app.log --extract --only-hashes --split-dir ./buckets --summary

# Ready-to-run Hashcat commands or John the Ripper --format TSV
cat dump.txt | hashhound --cmd --only-hashes
cat dump.txt | hashhound --john --only-hashes

# Filter by category (secrets, jwt, hashes, kdf, crackable, ad)
hashhound -f app.log --extract --only-hashes --only secrets,jwt
```

### Example Output

```text
$ cat dump.txt | hashhound --hashcat --only-hashes
-m 3200	bcrypt ($2a/$2b/$2y$)	100.0%	$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW
N/A	Argon2id/i/d	100.0%	$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY3OA$...
-m 12300	Oracle 11g/12c (S:/T:)	100.0%	H:9A8B7C6D5E4F3A2B1C0D9E8F...
-m 13100	Kerberos 5 TGS-REP	100.0%	$krb5tgs$23$*user$CORP.LOCAL$MSSQLSvc/db01.corp.local:1433*$...
-m 1410	Salted Raw Hash (hex:salt)	100.0%	9a8b7c6d...$deadbeef12345678
```

## CI / Pre-Commit & Ignore Rules

Use `--fail-on-find` (exit code `1` on any finding) with `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/v3rm1ll1on/hashhound
    rev: v1.5.0
    hooks:
      - id: hashhound
```

Allowlist test fixtures or dummy values via `.hashhoundignore` (auto-loaded from CWD), `--ignore <file>`, or inline `hashhound:ignore` comments:

```text
# .hashhoundignore
AKIAIOSFODNN7EXAMPLE
re:^test_dummy_
path:tests/*
```

## Burp Suite Integration

Passively scan HTTP traffic (responses, auth/cookie headers, and POST bodies) in real time inside **Burp Suite Community** or **Burp Suite Professional**.

![HashHound Burp Suite Extension](https://raw.githubusercontent.com/v3rm1ll1on/hashhound/main/docs/burp-preview.jpg)

### Requirements

1. **`hashhound-ai`** installed locally (`pip install hashhound-ai`)
2. **Jython Standalone JAR** (`jython-standalone-2.7.x.jar`, from [jython.org/download](https://www.jython.org/download)) set in Burp under **Extensions → Extensions Settings → Python environment**

### Setup

1. Print the path to the bundled Burp extension (included with `pip install hashhound-ai`, or download from [GitHub](https://github.com/v3rm1ll1on/hashhound/blob/main/integrations/burp/hashhound_burp.py)):
   ```bash
   hashhound --burp-path
   ```
2. In Burp Suite: **Extensions → Installed → Add** → Type `Python` → paste the `hashhound_burp.py` path.
3. Done — the extension automatically spawns a persistent local pipe worker from the same Python environment (no daemon to run, no open ports, exits automatically when Burp closes).

### Burp Highlights

- **Fast live scanning** (~10 ms per 200 KB JS/HTML bundle) with automatic `alg:none` JWT flagging
- **1-click toolbar filters:** `Show: All | Secrets & JWTs | Hashes & KDFs | Crackable`, `Hide Noisy (UUID/8-16Hex/DES)`, and `Only In-Scope`
- **Context-aware right-click menu:** *Copy Secret / Token / Hash*, paste-and-run *Copy Hashcat / John Command* (inline quoted hash), *Send Request to Repeater*, and *Ignore this value (all URLs)*
- **Details split-pane & export:** Forensics notes (`Unwrapped Base64`, `Double-encoded Hex`) and one-click **Export JSONL**

## Supported Formats (43 Classes)

- **Raw Hex:** CRC32, Half-MD5 / MySQL 3.23, MD5 / NTLM, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, Salted (`hex:salt`, `hex$salt`)
- **Password KDFs:** bcrypt (`$2a$/$2b$/$2y$/$2x$`), Argon2id/i/d, scrypt (`$scrypt$`, `$s2$`, `$7$`), yescrypt (`$y$`), PBKDF2 (SHA1/256/512, Django, macOS `$ml$`, Atlassian `{X-PBKDF2}`), md5crypt/APR1/SunMD5, sha256crypt (`$5$`), sha512crypt (`$6$`), phpass (`$P$/$H$`), Drupal 7 (`$S$`), DES crypt
- **Enterprise / AD / DB:** SAM/NTDS, NetNTLMv1/v2, Kerberos 5 (TGS-REP, AS-REP, AS-REQ), DCC2, MSSQL 2000–2019+, MySQL5, PostgreSQL (MD5, SCRAM-SHA-256), MongoDB (SCRAM-SHA-1), Oracle 11g/12c (`S:`, `T:`, `H:`), OpenLDAP (`{SSHA}`, `{SHA}`, `{SMD5}`)
- **Network / Disk / Archives:** WPA/WPA2 (`hc22000`, `hc16800`), Cisco Type 4/8/9, FortiGate (`AK1`/`AK2`), SNMPv3, BitLocker, LUKS, KeePass, 7z, RAR5, PKZIP2, PDF, MS Office, Bitcoin Core (`$bitcoin$`)
- **Tokens & Secrets:** JWT (flags unsigned `alg:none`), JWE, UUID/GUID, SSH/Cert fingerprints, Base64/Base64URL digests, 25+ cloud/API secret families & high-entropy tokens
- **Auto-Unwrapping & Noise Rejection:** `/etc/shadow`, `.htpasswd`, `sha256sum`/BSD checksums, URL-encoded, Base64-wrapped MCF/JWT/hex, URL query/OAuth fragment secrets, double-encoded hex, UTF-16LE/UTF-8-BOM files; rejects Base64 plaintext, file magic headers, IPv6/timestamps, JS/CSS/SVG noise

## Python API

```python
from hashhound import identify, identify_batch

res = identify("$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW")
# {'type': 'bcrypt ($2a/$2b/$2y$)', 'confidence': 1.0, 'hashcat_mode': '-m 3200', 'john_format': 'bcrypt', ...}

results = identify_batch(["d41d8cd98f00b204e9800998ecf8427e", "ghp_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f"])
```

## CLI Options

Run `hashhound --help` for the full grouped reference:

- **Input:** `targets...`, `-f/--file`, `-e/--extract`
- **Filtering & CI:** `--only-hashes`, `--only <cats>`, `--min-conf <float>`, `--ignore <file>`, `--fail-on-find`
- **Output:** `--hashcat`, `--john`, `--cmd`, `--split-dir <dir>`, `--json`, `--jsonl`, `--summary`
- **Burp Suite:** `--burp-path`, `--worker` (used automatically by the Burp extension)

## Disclaimer

This tool is intended strictly for authorized security testing, incident response, digital forensics, and educational purposes. Only analyze data and systems you own or have explicit permission to test. The authors assume no liability for misuse.

## License

MIT
