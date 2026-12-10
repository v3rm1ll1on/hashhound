"""
hashhound (Standalone ONNX Edition)
Zero-PyTorch, 43-Class Hybrid Neural + Forensics Hash, KDF, AD, DB, Network & Secret Identifier.
Requires only: onnxruntime, numpy, and hashhound.onnx.
"""

import argparse
import base64
from collections import Counter
import json
import os
import re
import sys
import urllib.parse
import numpy as np
import onnxruntime as ort

HASH_CLASSES: list[tuple[str, str, str]] = [
    ("CRC32 / 8-Hex",              "-m 11500",                     "32-bit CRC32 / Adler32 hex checksum"),
    ("Half-MD5 / MySQL3 (16-Hex)", "-m 5100 / -m 200",             "64-bit hex hash (Half-MD5, MySQL 3.23, xxHash64)"),
    ("MD5 / NTLM (32-Hex)",        "-m 0 (MD5) / -m 1000 (NTLM)",  "128-bit raw hex hash (MD5, NTLM, MD4)"),
    ("SHA-1 (40-Hex)",             "-m 100",                       "160-bit SHA-1 / RIPEMD-160 hex hash"),
    ("SHA-224 (56-Hex)",           "-m 1300 / -m 17300",           "224-bit SHA-224 / SHA3-224 hex hash"),
    ("SHA-256 (64-Hex)",           "-m 1400 / -m 17400",           "256-bit SHA-256 / SHA3-256 / BLAKE2s hex"),
    ("SHA-384 (96-Hex)",           "-m 10800 / -m 17500",          "384-bit SHA-384 / SHA3-384 hex hash"),
    ("SHA-512 (128-Hex)",          "-m 1700 / -m 17600",           "512-bit SHA-512 / SHA3-512 / BLAKE2b hex"),
    ("MSSQL 2000/2005 (0100...)",  "-m 132 / -m 131",              "MSSQL 2000/2005/2008 (0x0100 + salt + SHA1)"),
    ("MySQL5 (*40-Hex)",           "-m 300",                       "MySQL 4.1+ double-SHA1 (*UPPERHEX)"),
    ("DES crypt (13-Char)",        "-m 1500",                      "Traditional Unix DES crypt (13-char [./0-9A-Za-z])"),
    ("phpass ($P$/$H$)",           "-m 400",                       "WordPress / phpBB3 / Portable MD5 ($P$/$H$)"),
    ("md5crypt / apr1 ($1$)",      "-m 500 / -m 1600",             "Legacy Unix MD5 crypt ($1$) / Apache APR1"),
    ("sha256crypt ($5$)",          "-m 7400",                      "Linux /etc/shadow SHA-256 crypt ($5$)"),
    ("sha512crypt ($6$)",          "-m 1800",                      "Linux /etc/shadow SHA-512 crypt ($6$)"),
    ("yescrypt ($y$)",             "John: yescrypt",               "Modern Linux /etc/shadow yescrypt ($y$)"),
    ("bcrypt ($2a/$2b/$2y$)",      "-m 3200",                      "Blowfish-based password KDF"),
    ("Argon2id/i/d",               "N/A (slow KDF)",               "Modern memory-hard Argon2 password hash"),
    ("BLAKE2b-512 ($BLAKE2$)",     "-m 600",                       "BLAKE2b-512 modular format ($BLAKE2$...)"),
    ("LDAP {SSHA}/{SHA}/{SMD5}",   "-m 111 / -m 101 / -m 6300",    "OpenLDAP SSHA / SHA / SMD5 / SSHA256"),
    ("Salted Raw Hash (hex:salt)", "-m 10 / -m 20 / -m 110",       "Salted raw hash dump (MD5/SHA1/SHA256:salt)"),
    ("PBKDF2-SHA256",              "-m 10900 / -m 10000",          "PBKDF2-HMAC-SHA256 (Django / Python / Passlib)"),
    ("scrypt",                     "-m 8900",                      "Memory-hard scrypt KDF"),
    ("NetNTLMv2",                  "-m 5600",                      "Windows NTLMv2 challenge-response hash"),
    ("Kerberos 5 TGS-REP",         "-m 13100",                     "Kerberoasting TGS-REP ticket ($krb5tgs$)"),
    ("JWT (JSON Web Token)",       "-m 16500",                     "3-part Base64URL header.payload.signature"),
    ("UUID / GUID",                "N/A (Identifier)",             "128-bit UUIDv4 / Windows GUID"),
    ("Base64-Encoded Hash",        "Decode -> Hex",                "Base64-encoded 16/20/32/64-byte raw digest"),
    ("API Key / Secret Token",     "N/A (Secret)",                 "Cloud / GitHub / OpenAI / AWS-style secret token"),
    ("SSH / Cert Fingerprint",     "N/A (Fingerprint)",            "SHA256:... or colon-separated hex fingerprint"),
    ("Plaintext / Non-Hash",       "N/A",                          "Regular text, URL, path, or non-hash string"),
    ("SAM / NTDS.dit Dump",        "-m 1000 (NT) / -m 3000 (LM)",  "Windows SAM/NTDS line (user:rid:lm:nt:::)"),
    ("Kerberos 5 AS-REP",          "-m 18200",                     "AS-REP Roasting ticket ($krb5asrep$)"),
    ("DCC2 / MS-Cache v2",         "-m 2100",                      "Windows Domain Cached Credentials ($DCC2$)"),
    ("BitLocker ($bitlocker$)",    "-m 22100",                     "Windows BitLocker volume encryption hash"),
    ("MSSQL 2012+ (0x0200...)",    "-m 1731",                      "MSSQL 2012/2014/2019+ (0x0200 + salt + SHA-512)"),
    ("PostgreSQL SCRAM-SHA-256",   "-m 28600",                     "PostgreSQL 10+ SCRAM-SHA-256 password hash"),
    ("PostgreSQL MD5 (md5+32Hex)", "-m 12",                        "PostgreSQL legacy md5<32-hex> password hash"),
    ("Oracle 11g/12c (S:/T:)",     "-m 112 / -m 12300",            "Oracle 11g (S:60-hex) / 12c (T:160-hex) hash"),
    ("WPA/WPA2 PMKID / EAPOL",     "-m 22000",                     "Wi-Fi WPA*01* / WPA*02* hc22000 hash line"),
    ("Cisco Type 8/9 ($8$/$9$)",   "-m 9200 / -m 9300",            "Cisco IOS PBKDF2 ($8$) / scrypt ($9$) hash"),
    ("KeePass ($keepass$)",        "-m 13400",                     "KeePass 1/2 database master key hash"),
    ("Archive / Doc ($7z/$pdf$)",  "-m 11600 / -m 13000 / -m 10500", "Encrypted archive/doc ($7z$/$rar5$/$zip2$/$pdf$/$office$)"),
]

_HEX_SET = set("0123456789abcdefABCDEF")
_CRYPT_SET = set("./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_LDAP_RE = re.compile(r"^\{[A-Za-z0-9-]{2,14}\}[A-Za-z0-9+/=:$-]+$")
_SALTED_HEX_RE = re.compile(r"^([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})[:$][^\s:$]+$")
_DJANGO_SALTED_RE = re.compile(r"^(sha1|md5|sha256)\$([^$\s]+)\$[0-9a-fA-F]{32,64}$", re.IGNORECASE)
_COLON_PBKDF2_RE = re.compile(r"^(?:pbkdf2:)?(sha1|sha256|sha512):\d+:[^:\s]+:[^:\s]+$", re.IGNORECASE)
_NETNTLM_RE = re.compile(r"^[^:\s]+::[^:\s]*:([0-9a-fA-F]+):([0-9a-fA-F]+):([0-9a-fA-F]+)$")
_URL_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
_SAM_RE = re.compile(r"^([^:\s]+:\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::|[0-9a-fA-F]{32}:[^:\s]+:[0-9a-fA-F]{32})$")
_PG_MD5_RE = re.compile(r"^md5[0-9a-fA-F]{32}$")
_ORACLE_RE = re.compile(r"^[STH]:[0-9a-fA-F]{60,180}$")
_MSSQL12_RE = re.compile(r"^(0x)?0200([0-9a-fA-F]{136}|[0-9a-fA-F]{138})$")
_WPA_16800_RE = re.compile(r"^[0-9a-fA-F]{32}\*[0-9a-fA-F]{12}\*[0-9a-fA-F]{12}\*[0-9a-fA-F]+$")
_FORTIGATE_RE = re.compile(r"^AK[12][A-Za-z0-9+/=]{50,72}$")
_UUID_RE = re.compile(r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$")
_TAGGED_HEX_RE = re.compile(r"^(md5|sha1|sha-1|sha224|sha256|sha-256|sha384|sha512|sha-512|ntlm)[:=]([0-9a-fA-F]+)$", re.IGNORECASE)
_USER_HASH_RE = re.compile(r"^([A-Za-z0-9._@-]{1,64}):([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{56}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$")
_SHADOW_HTPASSWD_RE = re.compile(r"^([A-Za-z0-9._@-]{1,64}):(\$[^\s]+?)(?::\d*:\d*:\d*:\d*(?::.*)?)?$")
_GNUSUM_RE = re.compile(r"^([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{56}|[0-9a-fA-F]{64}|[0-9a-fA-F]{96}|[0-9a-fA-F]{128})\s+\*?([^\s]+)$")
_BSDSUM_RE = re.compile(r"^(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA2-256|SHA2-512)\s*\(([^)]+)\)\s*=\s*([0-9a-fA-F]{32,128})$", re.IGNORECASE)
_HEX0X_RE = re.compile(r"^0x([0-9a-fA-F]{32}|[0-9a-fA-F]{56}|[0-9a-fA-F]{64}|[0-9a-fA-F]{96}|[0-9a-fA-F]{128})$", re.IGNORECASE)
_SSH_FP_RE = re.compile(
    r"^(?:(?:SHA1|SHA256|SHA512):[A-Za-z0-9+/=-]{27,96}|"
    r"(?:MD5:)?(?:(?:[0-9a-fA-F]{2}:){15}|(?:[0-9a-fA-F]{2}:){19}|(?:[0-9a-fA-F]{2}:){31}|(?:[0-9a-fA-F]{2}:){63})[0-9a-fA-F]{2})$"
)
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]{22,88}={0,2}$")
_B64URL_DIGEST_LENS = {22, 24, 27, 28, 38, 40, 43, 44, 64, 86, 88}
_TOKEN_EXTRACT_RE = re.compile(r'[^\s"\',;<>()\[\]]{8,}')
_KEY_VAL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}=(.{8,})$")
_HC_MODE_RE = re.compile(r"-m\s+\d+")
_DIGEST_BYTE_LENS = {16, 20, 28, 32, 48, 64}
_RAW_HEX_LENGTHS = {0: 8, 1: 16, 2: 32, 3: 40, 4: 56, 5: 64, 6: 96, 7: 128}
_JWT_PREFIXES = ("eyJ", "ew", "eyA")
_B64_UNWRAP_PREFIXES = (
    "$2a$", "$2b$", "$2y$", "$2x$", "$argon2", "$6$", "$5$", "$1$", "$y$",
    "$apr1$", "$md5$", "$P$", "$H$", "$S$", "$scrypt$", "$s2$", "$7$",
    "$krb5", "$DCC2$", "$dcc2$", "$bitlocker$", "$luks$", "$keepass$",
    "$7z$", "$rar5$", "$zip2$", "$pkzip2$", "$pdf$", "$office$", "$bitcoin$",
    "$BLAKE2$", "$blake2$", "$ml$", "$4$", "$8$", "$9$", "$SNMPv3$",
    "pbkdf2_", "$pbkdf2", "$sha1$", "SCRAM-SHA-", "WPA*01*", "WPA*02*",
    "{SSHA", "{SHA", "{SMD5", "{X-PBKDF2}", "{PKCS5S2}", "eyJ",
)
_PREFIX_RULES: tuple[tuple[int, tuple[str, ...], int], ...] = (
    (11, ("$P$", "$H$", "$S$"), 30),
    (12, ("$1$", "$apr1$", "$md5$"), 26),
    (13, ("$5$",), 50),
    (14, ("$6$",), 90),
    (15, ("$y$",), 40),
    (16, ("$2a$", "$2b$", "$2y$", "$2x$"), 59),
    (17, ("$argon2id$", "$argon2i$", "$argon2d$"), 40),
    (18, ("$BLAKE2$", "$blake2$"), 70),
    (21, ("pbkdf2_sha256$", "$pbkdf2-sha256$", "$pbkdf2-sha512$", "$pbkdf2-sha1$", "$pbkdf2$", "$sha1$", "$ml$"), 32),
    (22, ("$scrypt$", "scrypt:", "$s2$", "$7$"), 32),
    (24, ("$krb5tgs$",), 40),
    (32, ("$krb5asrep$", "$krb5pa$"), 40),
    (33, ("$DCC2$", "$dcc2$"), 40),
    (34, ("$bitlocker$", "$luks$"), 40),
    (36, ("SCRAM-SHA-256$", "SCRAM-SHA-1$"), 40),
    (39, ("WPA*01*", "WPA*02*"), 50),
    (40, ("$4$", "$8$", "$9$", "$SNMPv3$", "$snmpv3$"), 35),
    (41, ("$keepass$",), 40),
    (42, ("$7z$", "$rar5$", "$zip2$", "$pkzip2$", "$pdf$", "$office$", "$bitcoin$"), 30),
)
_REGEX_RULES: tuple[tuple[int, re.Pattern[str]], ...] = (
    (19, _LDAP_RE), (20, _SALTED_HEX_RE), (26, _UUID_RE),
    (31, _SAM_RE), (35, _MSSQL12_RE), (37, _PG_MD5_RE), (38, _ORACLE_RE),
)
_FILE_MAGIC_SIGS: tuple[tuple[str, str], ...] = (
    ("504b0304", "ZIP / DOCX / JAR (PK\\x03\\x04)"),
    ("25504446", "PDF (%PDF)"),
    ("89504e47", "PNG image"),
    ("7f454c46", "Linux ELF binary"),
    ("ffd8ffe0", "JPEG image (JFIF)"),
    ("ffd8ffe1", "JPEG image (EXIF)"),
    ("ffd8ffdb", "JPEG image (raw)"),
    ("1f8b08", "GZIP archive"),
    ("4d5a9000", "Windows PE/EXE/DLL (MZ)"),
    ("52617221", "RAR archive (Rar!)"),
    ("377abcaf", "7-Zip archive"),
    ("53514c69", "SQLite 3 database"),
)

# Precomputed ASCII Lookup Tables (0..255) for fast single-pass NumPy encoding
_CHAR_ID_LUT = np.full(256, 97, dtype=np.int64)
for _c in range(32, 127):
    _CHAR_ID_LUT[_c] = _c - 31
_HEX_LUT = np.zeros(256, dtype=np.uint8)
for _ch in b"0123456789abcdefABCDEF":
    _HEX_LUT[_ch] = 1
_DIG_LUT = np.zeros(256, dtype=np.uint8)
for _ch in b"0123456789":
    _DIG_LUT[_ch] = 1
_LOW_LUT = np.zeros(256, dtype=np.uint8)
for _ch in range(ord("a"), ord("z") + 1):
    _LOW_LUT[_ch] = 1
_UPP_LUT = np.zeros(256, dtype=np.uint8)
for _ch in range(ord("A"), ord("Z") + 1):
    _UPP_LUT[_ch] = 1
_CRYPT_LUT = np.zeros(256, dtype=np.uint8)
for _ch in b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz":
    _CRYPT_LUT[_ch] = 1


def encode_string(s: str, max_len: int = 160) -> tuple[np.ndarray, list[float]]:
    s_strip = s.strip().strip('"').strip("'")
    raw = s_strip.encode("utf-8", errors="replace")
    length = len(s_strip)
    denom = max(length, 1)

    ids = np.zeros(max_len, dtype=np.int64)
    if raw:
        arr = np.frombuffer(raw, dtype=np.uint8)
        n = min(arr.size, max_len)
        ids[:n] = _CHAR_ID_LUT[arr[:n]]

        n_hex = int(_HEX_LUT[arr].sum())
        n_dig = int(_DIG_LUT[arr].sum())
        n_low = int(_LOW_LUT[arr].sum())
        n_upp = int(_UPP_LUT[arr].sum())
        n_crypt = int(_CRYPT_LUT[arr].sum())
        is_pure_hex = 1.0 if n_hex == arr.size else 0.0
        is_crypt_alpha = 1.0 if n_crypt == arr.size else 0.0

        # Shannon entropy via fast bincount on raw bytes
        bc = np.bincount(arr)
        nz = bc[bc > 0] / arr.size
        ent = float(-np.sum(nz * np.log2(nz)))
    else:
        n_hex = n_dig = n_low = n_upp = 0
        is_pure_hex = is_crypt_alpha = 0.0
        ent = 0.0

    n_dol = s_strip.count("$")
    n_col = s_strip.count(":")
    n_dot = s_strip.count(".")
    n_eq = s_strip.count("=")
    n_dash = s_strip.count("-")

    starts_dollar = 1.0 if s_strip.startswith("$") else 0.0
    starts_brace = 1.0 if s_strip.startswith("{") and "}" in s_strip[:12] else 0.0
    starts_0100 = 1.0 if (is_pure_hex and s_strip.startswith("0100") and length in (44, 52, 92, 96)) else 0.0
    is_hex_colon = 1.0 if (n_col == 1 and len(s_strip.split(":")[0]) in (32, 40, 64) and all(c in _HEX_SET for c in s_strip.split(":")[0])) else 0.0

    meta = [
        min(length / 160.0, 2.0), ent / 6.0, n_hex / denom, n_dig / denom, n_low / denom, n_upp / denom,
        min(n_dol / 5.0, 1.0), min(n_col / 16.0, 1.0), min(n_dot / 5.0, 1.0), min(n_eq / 3.0, 1.0),
        min(n_dash / 5.0, 1.0), 1.0 if s_strip.startswith("*") else 0.0,
        is_pure_hex, is_crypt_alpha, starts_dollar, starts_brace, starts_0100, is_hex_colon,
    ]
    return ids, meta


def _check_base64_digest(s: str) -> tuple[bool, bool]:
    if len(s) < 20 or all(c in _HEX_SET for c in s):
        return False, False
    raw = b""
    if len(s) % 4 == 0 and _B64_RE.match(s):
        try:
            raw = base64.b64decode(s, validate=True)
        except Exception:
            return False, False
    elif len(s) in _B64URL_DIGEST_LENS and _B64URL_RE.match(s):
        try:
            padded = s + ("=" * ((4 - len(s) % 4) % 4))
            raw = base64.urlsafe_b64decode(padded)
        except Exception:
            return False, False
    else:
        return False, False
    if not raw:
        return False, False
    printable_ratio = sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13)) / len(raw)
    if printable_ratio >= 0.85:
        return False, True
    return (len(raw) in _DIGEST_BYTE_LENS), False


def _preprocess_input(raw_text: str) -> tuple[str, list[str]]:
    notes: list[str] = []
    s = raw_text.strip().strip('"').strip("'")

    if _URL_ENC_RE.search(s):
        decoded = urllib.parse.unquote(s)
        if decoded != s:
            notes.append(f"URL-decoded input before analysis -> '{decoded[:64]}'")
            s = decoded

    # 1-stage Base64 unwrap for Base64-wrapped MCF/JWT/LDAP/Hex hashes (non-recursive)
    if len(s) >= 24 and len(s) % 4 == 0 and not all(c in _HEX_SET for c in s) and _B64_RE.match(s):
        try:
            raw_b64 = base64.b64decode(s, validate=True)
            if raw_b64 and sum(1 for b in raw_b64 if 32 <= b <= 126 or b in (9, 10, 13)) / len(raw_b64) >= 0.95:
                inner_b64 = raw_b64.decode("ascii", errors="ignore").strip()
                is_inner_hex = len(inner_b64) in (32, 40, 56, 64, 96, 128) and all(c in _HEX_SET for c in inner_b64)
                if inner_b64.startswith(_B64_UNWRAP_PREFIXES) or is_inner_hex:
                    notes.append(f"Unwrapped Base64-encoded hash payload -> '{inner_b64[:64]}'")
                    s = inner_b64
        except Exception:
            pass

    m_shadow = _SHADOW_HTPASSWD_RE.match(s)
    m_gnu = _GNUSUM_RE.match(s) if not m_shadow else None
    m_bsd = _BSDSUM_RE.match(s) if not (m_shadow or m_gnu) else None
    m_tag = _TAGGED_HEX_RE.match(s) if not (m_shadow or m_gnu or m_bsd) else None
    m_0x = _HEX0X_RE.match(s) if not (m_shadow or m_gnu or m_bsd or m_tag or _MSSQL12_RE.match(s)) else None

    if m_shadow:
        uname, mcf = m_shadow.group(1), m_shadow.group(2)
        notes.append(f"Shadow/htpasswd entry ('{uname}:<hash>') -> analyzing MCF payload")
        s = mcf
    elif m_gnu:
        hex_body, fname = m_gnu.group(1), m_gnu.group(2)
        notes.append(f"Checksum file line ('{fname}') -> analyzing {len(hex_body)}-char hex payload")
        s = hex_body
    elif m_bsd:
        alg, fname, hex_body = m_bsd.group(1).upper(), m_bsd.group(2), m_bsd.group(3)
        notes.append(f"BSD/OpenSSL {alg} checksum ('{fname}') -> analyzing {len(hex_body)}-char hex payload")
        s = hex_body
    elif m_tag:
        tag_name, hex_body = m_tag.group(1).upper(), m_tag.group(2)
        notes.append(f"Tagged prefix '{tag_name}' stripped -> analyzing {len(hex_body)}-char hex payload")
        s = hex_body
    elif m_0x:
        hex_body = m_0x.group(1)
        notes.append(f"0x hex prefix stripped -> analyzing {len(hex_body)}-char hex payload")
        s = hex_body
    else:
        m_uh = _USER_HASH_RE.match(s)
        if m_uh:
            uname, hex_body = m_uh.group(1), m_uh.group(2)
            # Do NOT treat hex:hex_salt (e.g. 32-hex:32-hex) as user:hash!
            if not (len(uname) in (32, 40, 64) and all(c in _HEX_SET for c in uname)):
                notes.append(f"User:Hash leak format ('{uname}:<hash>') -> analyzing {len(hex_body)}-char hex payload")
                s = hex_body

    if len(s) in (64, 80, 128) and all(c in _HEX_SET for c in s):
        try:
            raw_b = bytes.fromhex(s)
            ascii_hex_ratio = sum(1 for b in raw_b if chr(b) in _HEX_SET) / len(raw_b)
            if ascii_hex_ratio >= 0.90:
                inner = raw_b.decode("ascii", errors="replace")
                notes.append(f"Double-encoded ASCII-Hex detected ({ascii_hex_ratio*100:.0f}% hex ASCII)! Inner payload: '{inner}'")
                if ascii_hex_ratio >= 0.95:
                    s = inner
        except Exception:
            pass

    return s, notes


def apply_hybrid_constraints(logits: np.ndarray, raw_text: str) -> tuple[np.ndarray, list[str]]:
    s = raw_text.strip().strip('"').strip("'")
    notes: list[str] = []
    n = len(s)
    is_pure_hex = (n > 0 and all(c in _HEX_SET for c in s))
    is_crypt = (n > 0 and all(c in _CRYPT_SET for c in s))
    out = logits.astype(np.float64)
    neg_inf = -1e9

    for cls_idx, req_len in _RAW_HEX_LENGTHS.items():
        if not is_pure_hex or n != req_len:
            out[cls_idx] = neg_inf

    if n >= 4 and n % 2 == 0 and s.isascii() and s.isdigit() and int(s[:2]) <= 52:
        notes.append("Pure decimal digits starting with 00..52 -> could also be reversible Cisco Type 7!")

    if is_pure_hex and n in (44, 52, 92, 96) and s.startswith("0100"):
        out[8] += 6.0
        if n == 96:
            out[6] -= 4.0
    else:
        out[8] = neg_inf

    if not (s.startswith("*") and n == 41 and all(c in _HEX_SET for c in s[1:])):
        out[9] = neg_inf

    if not (n == 13 and is_crypt):
        out[10] = neg_inf

    for cls_idx, prefs, min_len in _PREFIX_RULES:
        matched_pref = next((p for p in prefs if s.startswith(p)), None)
        if matched_pref is not None:
            if n >= min_len:
                out[cls_idx] += 6.0
            else:
                out[cls_idx] = neg_inf
                notes.append(f"Truncated or malformed '{matched_pref}' hash (len={n} < {min_len})")
        else:
            out[cls_idx] = neg_inf

    if s.startswith("$S$"):
        notes.append("Drupal 7 Iterated SHA-512 ($S$ -> Hashcat -m 7900)")
    elif s.startswith("$4$"):
        notes.append("Cisco IOS Type 4 SHA-256 ($4$ -> Hashcat -m 5700)")
    elif s.startswith("$md5$"):
        notes.append("Solaris Crypt MD5 / SunMD5 ($md5$ -> Hashcat -m 3300)")
    elif s.startswith("SCRAM-SHA-1$"):
        notes.append("MongoDB / SASL SCRAM-SHA-1 (Hashcat -m 24100)")
    elif s.startswith(("{X-PBKDF2}", "{PKCS5S2}")):
        notes.append("Atlassian Crowd / Jira PBKDF2 ({X-PBKDF2}/{PKCS5S2} -> Hashcat -m 12001)")
    elif s.startswith("$ml$"):
        notes.append("macOS 10.8+ User Password Hash: PBKDF2-HMAC-SHA512 ($ml$ -> Hashcat -m 7100)")
    elif s.startswith("$bitcoin$"):
        notes.append("Bitcoin Core wallet.dat Master Key ($bitcoin$ -> Hashcat -m 11300)")
    elif s.startswith("$luks$"):
        notes.append("Linux LUKS Disk Encryption ($luks$ -> Hashcat -m 14600 / -m 29511)")
    elif s.startswith("$krb5pa$"):
        notes.append("Kerberos 5 AS-REQ Pre-Auth ($krb5pa$ -> Hashcat -m 7500 / -m 19800 / -m 19900)")
    elif s.startswith(("$SNMPv3$", "$snmpv3$")):
        notes.append("SNMPv3 Auth/Priv ($SNMPv3$ -> Hashcat -m 25000)")
    elif s.startswith(("$BLAKE2$", "$blake2$")):
        parts = s.split("$")
        if len(parts) >= 3 and len(parts[2]) == 64:
            notes.append("64-hex payload after $BLAKE2$ -> BLAKE2s-256 (256-bit), not BLAKE2b-512")

    if _WPA_16800_RE.match(s):
        out[39] = max(float(out[39]), 0.0) + 8.0
        notes.append("Legacy WPA PMKID format (hc16800 -> Hashcat -m 16800)")
    if _FORTIGATE_RE.match(s):
        out[40] = max(float(out[40]), 0.0) + 8.0
        out[28] = neg_inf
        notes.append("FortiGate FortiOS Password Hash (AK1/AK2 -> Hashcat -m 7000 / -m 26300)")

    m_cpb = _COLON_PBKDF2_RE.match(s)
    if m_cpb:
        out[21] = max(float(out[21]), 0.0) + 8.0
        out[29] = neg_inf
        alg = m_cpb.group(1).lower()
        mode_map = {"sha1": "-m 12000", "sha256": "-m 10900", "sha512": "-m 12100"}
        notes.append(f"Colon-delimited PBKDF2-HMAC-{alg.upper()} detected (Hashcat {mode_map.get(alg, '-m 10900')})")
    elif s.startswith("$pbkdf2-sha512$"):
        notes.append("Exact PBKDF2 subtype: PBKDF2-HMAC-SHA512 (Hashcat -m 12100)")
    elif s.startswith(("$sha1$", "$pbkdf2-sha1$", "$pbkdf2$")):
        notes.append("Exact PBKDF2 subtype: PBKDF2-HMAC-SHA1 / Cryptacular (Hashcat -m 12000)")

    m_dj = _DJANGO_SALTED_RE.match(s)
    if m_dj:
        out[20] = max(float(out[20]), 0.0) + 8.0
        out[28] = neg_inf
        alg = m_dj.group(1).lower()
        dj_map = {"sha1": "-m 124", "md5": "-m 120", "sha256": "-m 1410"}
        notes.append(f"Django legacy salted {alg.upper()} detected (Hashcat {dj_map.get(alg, '-m 124')})")

    m_ntlm = _NETNTLM_RE.match(s)
    if m_ntlm:
        g1, g2, g3 = m_ntlm.group(1), m_ntlm.group(2), m_ntlm.group(3)
        out[23] = max(float(out[23]), 0.0) + 6.0
        if sorted([len(g1), len(g2), len(g3)]) == [16, 48, 48]:
            notes.append("NetNTLMv1 detected (two 48-hex LM/NT responses -> Hashcat -m 5500, NOT -m 5600!)")
    else:
        out[23] = neg_inf

    for cls_idx, pattern in _REGEX_RULES:
        if pattern.match(s):
            out[cls_idx] += 6.0
            if cls_idx in (19, 20, 31, 38):
                out[29] = neg_inf
        elif not (cls_idx == 20 and m_dj):
            out[cls_idx] = neg_inf

    if not _SSH_FP_RE.match(s):
        out[29] = neg_inf

    if not s.isascii() or ":" in s or any(ord(c) < 33 for c in s):
        out[28] = neg_inf

    if is_pure_hex and n >= 8:
        sl = s.lower()
        for sig, label in _FILE_MAGIC_SIGS:
            if sl.startswith(sig):
                notes.append(f"Starts with known file magic bytes ({label}) -- likely raw binary hex dump, not a hash!")
                if n not in _RAW_HEX_LENGTHS.values():
                    out[30] += 6.0
                    out[28] = neg_inf
                break

    if s.startswith(_JWT_PREFIXES) and s.count(".") == 4:
        out[25] = max(float(out[25]), 0.0) + 8.0
        notes.append("5-part JWE (JSON Web Encryption: header.enc_key.iv.ciphertext.tag)")
    elif s.startswith(_JWT_PREFIXES) and s.count(".") == 1:
        out[25] = neg_inf
        notes.append("Unsigned / Truncated 2-part JWT detected (missing .signature / possible alg:none!)")
    elif not (s.startswith(_JWT_PREFIXES) and s.count(".") == 2):
        out[25] = neg_inf

    is_b64_digest, is_b64_ascii = _check_base64_digest(s)
    if is_b64_ascii:
        out[27] = neg_inf
        out[30] += 6.0
    elif is_b64_digest:
        out[27] = max(float(out[27]), 0.0) + 6.0
    else:
        out[27] = neg_inf

    return out, notes


def _softmax(x: np.ndarray) -> np.ndarray:
    m = np.max(x)
    e = np.exp(x - m)
    return e / np.sum(e)


def _best_hashcat_flag(base_mode: str, notes: list[str]) -> str:
    for note in notes:
        m = _HC_MODE_RE.search(note)
        if m:
            return m.group(0)
    m = _HC_MODE_RE.search(base_mode)
    return m.group(0) if m else "N/A"


def _build_hashcat_cmd(hc_mode: str, class_id: int, work_txt: str, notes: list[str]) -> str:
    if hc_mode == "N/A":
        return ""
    parts = ["hashcat", hc_mode]
    if class_id not in (24, 32, 33) and any(n.startswith(("Shadow/htpasswd entry", "User:Hash leak format")) for n in notes):
        parts.append("--username")
    if class_id == 20:
        m_dj = _DJANGO_SALTED_RE.match(work_txt)
        if m_dj:
            salt = m_dj.group(2)
        else:
            sep = ":" if ":" in work_txt else ("$" if "$" in work_txt else "")
            salt = work_txt.split(sep, 1)[1] if sep else ""
        if len(salt) >= 8 and len(salt) % 2 == 0 and all(c in _HEX_SET for c in salt):
            parts.append("--hex-salt")
    parts.extend(["hashes.txt", "wordlist.txt"])
    return " ".join(parts)


def load_onnx_session() -> ort.InferenceSession:
    onnx_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hashhound.onnx")
    if not os.path.exists(onnx_path):
        print(f"Error: {onnx_path} not found!", file=sys.stderr)
        sys.exit(1)
    opts = ort.SessionOptions()
    opts.log_severity_level = 3
    opts.intra_op_num_threads = min(os.cpu_count() or 4, 8)
    opts.inter_op_num_threads = 1
    return ort.InferenceSession(onnx_path, sess_options=opts, providers=["CPUExecutionProvider"])


def analyze_batch(session: ort.InferenceSession, raw_items: list[str], batch_size: int = 256, top_k: int = 3) -> list[dict]:
    if not raw_items:
        return []

    prepped = [_preprocess_input(txt) for txt in raw_items]
    encoded = [encode_string(w) for w, _ in prepped]
    all_ids = np.stack([e[0] for e in encoded], axis=0)
    all_meta = np.array([e[1] for e in encoded], dtype=np.float32)

    raw_logits_chunks = []
    for s in range(0, len(raw_items), batch_size):
        out = session.run(None, {"char_ids": all_ids[s:s + batch_size], "meta": all_meta[s:s + batch_size]})[0]
        raw_logits_chunks.append(out)
    raw_logits_all = np.concatenate(raw_logits_chunks, axis=0)

    results: list[dict] = []
    for i, raw_txt in enumerate(raw_items):
        work_txt, pre_notes = prepped[i]
        logits, c_notes = apply_hybrid_constraints(raw_logits_all[i], work_txt)
        notes = pre_notes + c_notes
        probs = _softmax(logits)
        top_idx = np.argsort(probs)[::-1][:top_k]

        top_preds = []
        for idx in top_idx:
            name, hc_mode, desc = HASH_CLASSES[int(idx)]
            top_preds.append({
                "class_id": int(idx),
                "type": name,
                "confidence": round(float(probs[idx]), 4),
                "hashcat": hc_mode,
                "description": desc,
            })

        best = top_preds[0]
        hc_flag = _best_hashcat_flag(best["hashcat"], notes)
        results.append({
            "input": raw_txt.strip(),
            "normalized": work_txt,
            "length": len(work_txt),
            "entropy": round(encoded[i][1][1] * 6.0, 2),
            "type": best["type"],
            "class_id": best["class_id"],
            "confidence": best["confidence"],
            "hashcat_mode": hc_flag,
            "hashcat_cmd": _build_hashcat_cmd(hc_flag, best["class_id"], work_txt, notes),
            "hashcat_all": best["hashcat"],
            "low_confidence": best["confidence"] < 0.65,
            "notes": notes,
            "top_k": top_preds,
        })
    return results


def extract_candidates(lines: list[str], seen: set[str] | None = None) -> list[str]:
    if seen is None:
        seen = set()
    out: list[str] = []
    for line in lines:
        for tok in _TOKEN_EXTRACT_RE.findall(line):
            tok = tok.strip(".,;")
            if tok.endswith(":") and not tok.endswith("::"):
                tok = tok[:-1]
            # Skip dangling 'KEY=' fragments from quoted KEY="value" assignments
            if tok.endswith("=") and not _B64_RE.match(tok):
                continue
            m_kv = _KEY_VAL_RE.match(tok)
            if m_kv and not _B64_RE.match(tok):
                # Prefer only the value side of key=value to avoid duplicate plaintext entries
                cand = m_kv.group(1).strip("\"'")
            else:
                cand = tok
            if len(cand) >= 8 and cand not in seen:
                seen.add(cand)
                out.append(cand)
    return out


def _use_color(args: argparse.Namespace) -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if args.json or args.jsonl or args.hashcat or args.cmd:
        return False
    return sys.stdout.isatty()


def print_pretty(res: dict, color: bool = False) -> None:
    clean = res["input"]
    preview = clean if len(clean) <= 72 else clean[:69] + "..."
    c_bold = "\033[1m" if color else ""
    c_cyan = "\033[36m" if color else ""
    c_red = "\033[31m" if color else ""
    c_grn = "\033[32m" if color else ""
    c_yel = "\033[33m" if color else ""
    c_rst = "\033[0m" if color else ""

    print(f"\n{c_bold}Input:{c_rst}   {preview}")
    print(f"Stats:   len={res['length']} | entropy={res['entropy']:.2f} bits/char")
    for rank, pred in enumerate(res["top_k"], 1):
        if rank == 1 or pred["confidence"] >= 0.01:
            conf = pred["confidence"]
            c_conf = (c_grn if conf >= 0.90 else (c_yel if conf >= 0.65 else c_red)) if (color and rank == 1) else ""
            print(f"  #{rank} {c_conf}{pred['type']:<28} | {conf*100:6.2f}%{c_rst if c_conf else ''} | Hashcat: {pred['hashcat']:<30} | {pred['description']}")
    for note in res["notes"]:
        print(f"  {c_cyan}[*] NOTE: {note}{c_rst}")
    if res["low_confidence"]:
        print(f"  {c_red}[!] LOW CONFIDENCE -- possibly malformed, truncated, or unknown format!{c_rst}")


def _get_version() -> str:
    try:
        from hashhound import __version__
        return __version__
    except Exception:
        return "unknown"


def _is_existing_file(s: str) -> bool:
    if not s or len(s) >= 260 or "\x00" in s:
        return False
    try:
        return os.path.isfile(s)
    except OSError:
        return False


def _stream_file(path: str, chunk_size: int):
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        buf: list[str] = []
        for line in fh:
            s = line.rstrip("\r\n")
            if s.strip():
                buf.append(s)
                if len(buf) >= chunk_size:
                    yield buf
                    buf = []
        if buf:
            yield buf


def _iter_input_chunks(args: argparse.Namespace, chunk_size: int = 256):
    for fpath in args.file:
        yield from _stream_file(fpath, chunk_size)

    if args.targets:
        raw_buf: list[str] = []
        for t in args.targets:
            if _is_existing_file(t):
                if raw_buf:
                    yield raw_buf
                    raw_buf = []
                yield from _stream_file(t, chunk_size)
            else:
                raw_buf.append(t)
                if len(raw_buf) >= chunk_size:
                    yield raw_buf
                    raw_buf = []
        if raw_buf:
            yield raw_buf
    elif not args.file and not sys.stdin.isatty():
        buf: list[str] = []
        for line in sys.stdin:
            s = line.rstrip("\r\n")
            if s.strip():
                buf.append(s)
                if len(buf) >= chunk_size:
                    yield buf
                    buf = []
        if buf:
            yield buf


def main() -> None:
    parser = argparse.ArgumentParser(description="hashhound: Neural + Forensics Hash, KDF & Secret Identifier")
    parser.add_argument("targets", nargs="*", help="Hash/token strings or file paths to identify (or pipe via stdin)")
    parser.add_argument("--file", "-f", action="append", default=[], help="Path to file (repeatable; reads stdin when piped)")
    parser.add_argument("--extract", "-e", action="store_true", help="Extract candidate tokens from unstructured logs/configs")
    parser.add_argument("--json", action="store_true", help="Output results as a JSON array")
    parser.add_argument("--jsonl", action="store_true", help="Output one compact JSON object per line")
    parser.add_argument("--hashcat", action="store_true", help="Output concise '<hashcat_mode>\\t<type>\\t<conf>\\t<normalized>' lines")
    parser.add_argument("--cmd", action="store_true", help="Output deduplicated ready-to-run Hashcat commands")
    parser.add_argument("--only-hashes", action="store_true", help="Filter out Plaintext/Non-Hash and low-confidence noise")
    parser.add_argument("--min-conf", type=float, default=0.0, help="Minimum confidence threshold (0.0..1.0)")
    parser.add_argument("--summary", "--stats", dest="summary", action="store_true", help="Print batch summary statistics at the end")
    parser.add_argument("-V", "--version", action="version", version=f"hashhound {_get_version()}")
    args = parser.parse_args()

    if not args.file and not args.targets and sys.stdin.isatty():
        parser.print_help()
        sys.exit(0)

    session = load_onnx_session()
    color = _use_color(args)
    seen: set[str] = set()
    seen_cmds: set[str] = set()
    all_json_results: list[dict] = []
    total_checked = 0
    total_shown = 0
    low_conf_count = 0
    type_counts: Counter[str] = Counter()

    for chunk in _iter_input_chunks(args, chunk_size=256):
        items = extract_candidates(chunk, seen=seen) if args.extract else chunk
        if not items:
            continue
        results = analyze_batch(session, items, batch_size=256)
        total_checked += len(results)
        filtered = [
            r for r in results
            if r["confidence"] >= args.min_conf and not (args.only_hashes and (r["class_id"] == 30 or r["low_confidence"]))
        ]
        total_shown += len(filtered)
        for r in filtered:
            type_counts[r["type"]] += 1
            if r["low_confidence"]:
                low_conf_count += 1

        if args.json:
            all_json_results.extend(filtered)
        elif args.jsonl:
            for r in filtered:
                print(json.dumps(r, ensure_ascii=False), flush=True)
        elif args.hashcat:
            for r in filtered:
                print(f"{r['hashcat_mode']}\t{r['type']}\t{r['confidence']*100:.1f}%\t{r['normalized']}", flush=True)
        elif args.cmd:
            for r in filtered:
                cmd = r["hashcat_cmd"]
                if cmd and cmd not in seen_cmds:
                    seen_cmds.add(cmd)
                    print(cmd, flush=True)
        else:
            for r in filtered:
                print_pretty(r, color=color)

    if args.json:
        print(json.dumps(all_json_results, indent=2, ensure_ascii=False))

    if args.summary:
        out_stream = sys.stderr if (args.json or args.jsonl or args.hashcat or args.cmd) else sys.stdout
        top_str = " | ".join(f"{k}: {v:,}" for k, v in type_counts.most_common(8)) or "none"
        print(f"\n=== Summary ===", file=out_stream)
        print(f"Checked: {total_checked:,} | Shown: {total_shown:,} | Low Confidence: {low_conf_count:,}", file=out_stream)
        print(f"Top types: {top_str}", file=out_stream)


if __name__ == "__main__":
    main()
