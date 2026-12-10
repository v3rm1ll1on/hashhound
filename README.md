# hashhound

Hybrid neural + rule-based identifier for hashes, KDFs, authentication tickets, and secrets.
Runs standalone on CPU via ONNX Runtime (`~1.8 MB` model, no PyTorch required).

## Why not regex-only?

Classic tools like `hashid` match raw regexes and frequently produce false positives on zero-entropy strings, Base64-encoded ASCII text, or raw file headers. `hashhound` combines a character-level CNN/Transformer classifier (43 classes) with deterministic charset, prefix, and decoding checks:

- Distinguishes binary Base64 digests from Base64-encoded ASCII plaintext
- Flags raw file magic headers (`PK\x03\x04`, `%PDF`, PNG, ELF) and zero-entropy placeholders
- Pre-processes URL-encoded dumps (`%3A`), `user:hash`, `algo=hex`, and double-encoded ASCII hex
- Outputs calibrated confidence scores, Hashcat `-m` flags, and `LOW CONFIDENCE` warnings on truncated or unknown inputs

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

## Usage

```bash
# Single hash
hashhound '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW'

# Pipe dump into Hashcat-mode table (filters out plaintext and low-confidence noise)
cat dump.txt | hashhound --hashcat --only-hashes

# JSONL stream for jq / SIEM pipelines
cat dump.txt | hashhound --jsonl

# Extract hashes and secrets from unstructured logs or .env files
hashhound --file app.log --extract --only-hashes --min-conf 0.75
```

## Options

| Flag | Description |
| :--- | :--- |
| `-f, --file <path>` | Read inputs from file (reads `stdin` automatically when piped) |
| `-e, --extract` | Tokenize unstructured logs/configs and extract candidate hashes/secrets |
| `--hashcat` | Tab-separated output: `<mode>\t<type>\t<confidence>\t<normalized>` |
| `--json` / `--jsonl` | Output full metadata as JSON array or line-delimited JSON |
| `--only-hashes` | Exclude plaintext and low-confidence (`< 0.65`) results |
| `--min-conf <float>` | Minimum confidence threshold (`0.0` to `1.0`) |

## Disclaimer

This tool is intended strictly for authorized security testing, incident response, digital forensics, and educational purposes. Only analyze data and systems you own or have explicit permission to test. The authors assume no liability for misuse.

## License

MIT
