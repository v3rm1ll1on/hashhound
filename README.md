# hashhound

[![PyPI version](https://img.shields.io/pypi/v/hashhound-ai.svg)](https://pypi.org/project/hashhound-ai/)
[![CI](https://github.com/v3rm1ll1on/hashhound/actions/workflows/ci.yml/badge.svg)](https://github.com/v3rm1ll1on/hashhound/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/pypi/pyversions/hashhound-ai.svg)](https://pypi.org/project/hashhound-ai/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Hybrid neural + forensics identifier for hashes, KDFs, authentication tickets, and secrets.
Runs standalone on CPU via ONNX Runtime (`1.9 MB` model, no PyTorch required).

## Why not regex-only?

Classic tools like `hashid` match raw regexes and frequently produce false positives on zero-entropy strings, Base64-encoded ASCII text, or raw file headers. `hashhound` combines a character-level CNN/Transformer classifier (43 classes) with deterministic charset, prefix, and decoding checks:

- Distinguishes binary Base64 / Base64URL digests from Base64-encoded ASCII plaintext, and unwraps Base64-encoded MCF/JWT/hex hashes
- Flags raw file magic headers (`PK\x03\x04`, `%PDF`, PNG, JPEG, ELF, PE/EXE, GZIP, RAR, 7z, SQLite) and zero-entropy placeholders
- Pre-processes `/etc/shadow`, `.htpasswd`, `sha256sum`/BSD checksums, URL-encoded dumps (`%3A`), `user:hash`, `algo=hex`, `0x` hex, and double-encoded ASCII hex
- Outputs calibrated confidence scores, Hashcat `-m` flags, ready-to-run Hashcat commands (`--cmd`), and `LOW CONFIDENCE` warnings on truncated or unknown inputs

## Supported Formats

- **Raw Hex:** CRC32, Half-MD5 / MySQL 3.23, MD5 / NTLM, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, Salted (`hex:salt`, `hex$salt`)
- **Password KDFs:** bcrypt (`$2a$/$2b$/$2y$/$2x$`), Argon2id/i/d, scrypt (`$scrypt$`, `$s2$`, `$7$`), yescrypt (`$y$`), PBKDF2 (SHA1/SHA256/SHA512, Django, macOS `$ml$`, Atlassian `{X-PBKDF2}`), md5crypt/APR1/SunMD5, sha256crypt (`$5$`), sha512crypt (`$6$`), phpass (`$P$/$H$`), Drupal 7 (`$S$`), DES crypt
- **Enterprise / AD / DB:** SAM/NTDS dumps, NetNTLMv1/v2, Kerberos 5 (TGS-REP, AS-REP, AS-REQ), DCC2, MSSQL 2000/2005/2012+, MySQL5, PostgreSQL (MD5, SCRAM-SHA-256), MongoDB (SCRAM-SHA-1), Oracle 11g/12c (`S:`, `T:`, `H:`), OpenLDAP (`{SSHA}`, `{SHA}`, `{SMD5}`)
- **Network / Disk / Archives:** WPA/WPA2 (`hc22000`, legacy `hc16800`), Cisco Type 4/8/9, FortiGate (`AK1`/`AK2`), SNMPv3, BitLocker, LUKS, KeePass, 7z, RAR5, PKZIP2, PDF, MS Office, Bitcoin Core (`$bitcoin$`)
- **Tokens & Non-Hashes:** JWT (3-part) & JWE (5-part), UUID/GUID, SSH/Cert fingerprints, API keys, Base64 digests, plaintext rejection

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

# Pipe dump into Hashcat-mode table (filters out plaintext and low-confidence noise)
cat dump.txt | hashhound --hashcat --only-hashes

# Generate deduplicated ready-to-run Hashcat commands (auto-adds --username / --hex-salt)
hashhound -f app.log --extract --only-hashes --cmd

# Auto-split mixed dump into per-mode Hashcat bucket files + run_hashcat.sh
hashhound -f app.log --extract --only-hashes --split-dir ./buckets --summary

# Output John the Ripper --format flags
cat dump.txt | hashhound --john --only-hashes

# JSONL stream for jq / SIEM pipelines (chunked streaming, constant memory)
cat dump.txt | hashhound --jsonl
```

### Example Output

```text
$ cat dump.txt | hashhound --hashcat --only-hashes
-m 3200    bcrypt ($2a/$2b/$2y$)         100.0%  $2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW
N/A        Argon2id/i/d                  100.0%  $argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY3OA$...
-m 1731    MSSQL 2012+ (0x0200...)       100.0%  02003a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f...
-m 13100   Kerberos 5 TGS-REP            100.0%  $krb5tgs$23$*user$CORP.LOCAL$MSSQLSvc/db01.corp.local:1433*$...
-m 10      Salted Raw Hash (hex:salt)    100.0%  5f4dcc3b5aa765d61d8327deb882cf99:salt1234
```

## Python API

```python
from hashhound import identify, identify_batch

res = identify("$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW")
# {'type': 'bcrypt ($2a/$2b/$2y$)', 'confidence': 1.0, 'hashcat_mode': '-m 3200', 'entropy': 4.96, ...}

results = identify_batch(["d41d8cd98f00b204e9800998ecf8427e", "ghp_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f"])
```

## Performance

- **Model footprint:** `1.8 MB` ONNX (`hashhound.onnx`), zero PyTorch dependency
- **Warm single-call latency:** `~1.0 ms` on CPU
- **Batched throughput:** `~1,900 hashes/sec` on CPU (`identify_batch` / streamed CLI chunks)

## Options

| Flag | Description |
| :--- | :--- |
| `-f, --file <path>` | Read inputs from file (repeatable; reads `stdin` automatically when piped) |
| `-e, --extract` | Tokenize unstructured logs/configs/JSON and extract candidate hashes/secrets |
| `--hashcat` | Clean TSV output: `<mode>\t<type>\t<confidence>\t<normalized>` |
| `--john` | Clean TSV output with John the Ripper `--format=...` flags |
| `--cmd` | Output deduplicated ready-to-run `hashcat` commands (`--username`, `--hex-salt`) |
| `--split-dir <dir>` | Write deduplicated per-mode hash bucket files + `run_hashcat.sh` into `<dir>` |
| `--json` / `--jsonl` | Output full metadata as JSON array or streamed line-delimited JSON |
| `--only-hashes` | Exclude plaintext and low-confidence (`< 0.65`) results |
| `--min-conf <float>` | Minimum confidence threshold (`0.0` to `1.0`) |
| `--summary` / `--stats` | Print batch summary counts (written to `stderr` in machine-output modes) |
| `-V, --version` | Print installed `hashhound` version |

## Disclaimer

This tool is intended strictly for authorized security testing, incident response, digital forensics, and educational purposes. Only analyze data and systems you own or have explicit permission to test. The authors assume no liability for misuse.

## License

MIT
