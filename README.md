# hashhound

[![PyPI version](https://img.shields.io/pypi/v/hashhound-ai.svg)](https://pypi.org/project/hashhound-ai/)
[![CI](https://github.com/v3rm1ll1on/hashhound/actions/workflows/ci.yml/badge.svg)](https://github.com/v3rm1ll1on/hashhound/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/pypi/pyversions/hashhound-ai.svg)](https://pypi.org/project/hashhound-ai/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Fast, standalone identifier for hashes, password KDFs, authentication tickets, and leaked secrets — built for pentesting, incident response, and automated triage.

## Why hashhound?

Regex-only tools like classic `hashid` trigger constantly on zero-entropy strings, Base64-encoded text, JS identifiers, or raw file headers. `hashhound` pairs a compact character-level neural classifier (43 classes) with deterministic format, charset, and decoding checks:

- **High-signal filtering:** Rejects Base64 plaintext, IPv6/MAC/timestamps, JS/CSS/SVG noise, zero-entropy placeholders, and raw file magic headers (`PK\x03\x04`, `%PDF`, PNG, JPEG, ELF, PE/EXE, GZIP, RAR, 7z, SQLite)
- **Automatic unwrapping:** Handles `/etc/shadow`, `.htpasswd`, `sha256sum`/BSD checksums, URL-encoded dumps (`%3A`), Base64-wrapped MCF/JWT/hex hashes, `user:hash`, `algo=hex`, `0x` hex, URL query/OAuth fragment secrets, and double-encoded ASCII hex
- **Actionable output:** Exact Hashcat `-m` flags, ready-to-run Hashcat commands (`--cmd`), John the Ripper `--format` flags (`--john`), auto-bucketed output (`--split-dir`), and calibrated `LOW CONFIDENCE` warnings

## Supported Formats

- **Raw Hex:** CRC32, Half-MD5 / MySQL 3.23, MD5 / NTLM, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, Salted (`hex:salt`, `hex$salt`)
- **Password KDFs:** bcrypt (`$2a$/$2b$/$2y$/$2x$`), Argon2id/i/d, scrypt (`$scrypt$`, `$s2$`, `$7$`), yescrypt (`$y$`), PBKDF2 (SHA1/SHA256/SHA512, Django, macOS `$ml$`, Atlassian `{X-PBKDF2}`), md5crypt/APR1/SunMD5, sha256crypt (`$5$`), sha512crypt (`$6$`), phpass (`$P$/$H$`), Drupal 7 (`$S$`), DES crypt
- **Enterprise / AD / DB:** SAM/NTDS dumps, NetNTLMv1/v2, Kerberos 5 (TGS-REP, AS-REP, AS-REQ), DCC2, MSSQL 2000/2005/2012+, MySQL5, PostgreSQL (MD5, SCRAM-SHA-256), MongoDB (SCRAM-SHA-1), Oracle 11g/12c (`S:`, `T:`, `H:`), OpenLDAP (`{SSHA}`, `{SHA}`, `{SMD5}`)
- **Network / Disk / Archives:** WPA/WPA2 (`hc22000`, legacy `hc16800`), Cisco Type 4/8/9, FortiGate (`AK1`/`AK2`), SNMPv3, BitLocker, LUKS, KeePass, 7z, RAR5, PKZIP2, PDF, MS Office, Bitcoin Core (`$bitcoin$`)
- **Tokens & Secrets:** JWT (3-part, flags unsigned `alg:none`), JWE (5-part), UUID/GUID, SSH/Cert fingerprints (`SHA1:`, `SHA256:`, colon-hex), Base64/Base64URL digests, and 25+ cloud/API secret formats plus generic high-entropy tokens

## Installation

```bash
pip install hashhound-ai
```

Or from source:

```bash
git clone https://github.com/v3rm1ll1on/hashhound.git
cd hashhound
pip install .
```

## CLI Usage

```bash
# Single or multiple targets / files
hashhound '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW'
hashhound dump1.txt dump2.txt --only-hashes --summary

# Pipe dump into Hashcat-mode TSV (filters out plaintext and low-confidence noise)
cat dump.txt | hashhound --hashcat --only-hashes

# Generate deduplicated ready-to-run Hashcat commands (auto-adds --username / --hex-salt)
hashhound -f app.log --extract --only-hashes --cmd

# Auto-split mixed dump into per-mode Hashcat bucket files + run_hashcat.sh
hashhound -f app.log --extract --only-hashes --split-dir ./buckets --summary

# Output John the Ripper --format flags
cat dump.txt | hashhound --john --only-hashes

# Streamed JSONL for jq / SIEM pipelines (constant memory, supports UTF-8 & UTF-16 BOM)
cat dump.txt | hashhound --jsonl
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

## Burp Suite Integration

Passively scan HTTP traffic (responses, auth/cookie headers, and POST bodies) in real time directly inside **Burp Suite Community** or **Burp Suite Professional**.

![HashHound Burp Suite Extension](https://raw.githubusercontent.com/v3rm1ll1on/hashhound/main/docs/burp-preview.jpg)

### Requirements

1. **`hashhound-ai`** installed locally (`pip install hashhound-ai`)
2. **Jython Standalone JAR** (`jython-standalone-2.7.x.jar`, available from [jython.org/download](https://www.jython.org/download)) configured in Burp under **Extensions → Extensions Settings → Python environment**

### Setup

1. Start the local scan daemon (binds strictly to `127.0.0.1:8765`):
   ```bash
   hashhound --serve
   ```
2. Locate the bundled Burp extension (included with `pip install hashhound-ai`, or download from [GitHub](https://github.com/v3rm1ll1on/hashhound/blob/main/integrations/burp/hashhound_burp.py)):
   ```bash
   hashhound --burp-path
   ```
3. In Burp Suite, open **Extensions → Installed → Add**:
   - **Extension type:** `Python`
   - **Extension file:** paste the path printed by `hashhound --burp-path`
4. Open the new **`HashHound`** tab and click **Test Connection**.

### Burp Features

- **Live passive scanning** with fast pre-filtering (~10 ms per 200 KB JS/HTML bundle)
- **Live noise toggle:** `Hide Noisy (UUID/8-16Hex/DES)` switches visibility instantly without re-scanning; `Only In-Scope` limits scanning to your Burp Target Scope
- **Context-aware right-click menu:** *Copy Secret / Copy Token / Copy Hash*, paste-and-run *Copy Hashcat Command* / *Copy John Command* (with single-quoted inline hash), and *Send Request to Repeater*
- **Details split-pane & export:** Click any row to inspect commands and forensics notes (`Unwrapped Base64`, `Double-encoded Hex`, `alg:none JWT`); click **Export JSONL** to save all findings

## Python API

```python
from hashhound import identify, identify_batch

res = identify("$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW")
# {'type': 'bcrypt ($2a/$2b/$2y$)', 'confidence': 1.0, 'hashcat_mode': '-m 3200', 'john_format': 'bcrypt', ...}

results = identify_batch(["d41d8cd98f00b204e9800998ecf8427e", "ghp_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f"])
```

## Options

| Flag | Description |
| :--- | :--- |
| `-f, --file <path>` | Read inputs from file (repeatable; reads `stdin` automatically when piped) |
| `-e, --extract` | Tokenize unstructured logs/configs/JSON/URLs and extract candidate hashes & secrets |
| `--hashcat` | Clean TSV output: `<mode>\t<type>\t<confidence>\t<normalized>` |
| `--john` | Clean TSV output with John the Ripper `--format=...` flags |
| `--cmd` | Output deduplicated ready-to-run `hashcat` commands (`--username`, `--hex-salt`) |
| `--split-dir <dir>` | Write deduplicated per-mode hash bucket files + `run_hashcat.sh` into `<dir>` |
| `--json` / `--jsonl` | Output full metadata as JSON array or streamed line-delimited JSON |
| `--only-hashes` | Exclude plaintext and low-confidence (`< 0.65`) results |
| `--min-conf <float>` | Minimum confidence threshold (`0.0` to `1.0`) |
| `--summary` / `--stats` | Print batch summary counts (written to `stderr` in machine-output modes) |
| `--serve` | Run local HTTP scan server on `127.0.0.1:8765` (`--host`, `--port`) for Burp/ZAP |
| `--burp-path` | Print the local path to the bundled Burp Suite extension (`hashhound_burp.py`) |
| `-V, --version` | Print installed `hashhound` version |

## Disclaimer

This tool is intended strictly for authorized security testing, incident response, digital forensics, and educational purposes. Only analyze data and systems you own or have explicit permission to test. The authors assume no liability for misuse.

## License

MIT
