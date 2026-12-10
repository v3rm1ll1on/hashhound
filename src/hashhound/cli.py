"""
hashhound v5.0 (Standalone ONNX Edition)
Zero-PyTorch, 43-Class Hybrid Neural + Forensics Hash, KDF, AD, DB, Network & Secret Identifier.
Requires only: onnxruntime, numpy, and hashhound.onnx.
"""

import argparse
import base64
import json
import math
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
_DJANGO_SALTED_RE = re.compile(r"^(sha1|md5|sha256)\$[^$\s]+\$[0-9a-fA-F]{32,64}$", re.IGNORECASE)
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
_USER_HASH_RE = re.compile(r"^([A-Za-z0-9._@-]{1,32}):([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{56}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_TOKEN_EXTRACT_RE = re.compile(r'[^\s"\',;<>()\[\]]{8,}')
_KEY_VAL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}=(.{8,})$")
_HC_MODE_RE = re.compile(r"-m\s+\d+")
_DIGEST_BYTE_LENS = {16, 20, 28, 32, 48, 64}
_RAW_HEX_LENGTHS = {0: 8, 1: 16, 2: 32, 3: 40, 4: 56, 5: 64, 6: 96, 7: 128}
_JWT_PREFIXES = ("eyJ", "ew", "eyA")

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
    if len(s) < 20 or len(s) % 4 != 0 or not _B64_RE.match(s):
        return False, False
    try:
        raw = base64.b64decode(s, validate=True)
    except Exception:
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

    m_tag = _TAGGED_HEX_RE.match(s)
    if m_tag:
        tag_name, hex_body = m_tag.group(1).upper(), m_tag.group(2)
        notes.append(f"Tagged prefix '{tag_name}' stripped -> analyzing {len(hex_body)}-char hex payload")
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
    out = logits.astype(np.float64).copy()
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

    prefix_rules: list[tuple[int, tuple[str, ...]]] = [
        (11, ("$P$", "$H$", "$S$")),
        (12, ("$1$", "$apr1$", "$md5$")),
        (13, ("$5$",)),
        (14, ("$6$",)),
        (15, ("$y$",)),
        (16, ("$2a$", "$2b$", "$2y$", "$2x$")),
        (17, ("$argon2id$", "$argon2i$", "$argon2d$")),
        (18, ("$BLAKE2$", "$blake2$")),
        (21, ("pbkdf2_sha256$", "$pbkdf2-sha256$", "$pbkdf2-sha512$", "$pbkdf2-sha1$", "$pbkdf2$", "$sha1$", "$ml$")),
        (22, ("$scrypt$", "scrypt:", "$s2$", "$7$")),
        (24, ("$krb5tgs$",)),
        (32, ("$krb5asrep$", "$krb5pa$")),
        (33, ("$DCC2$", "$dcc2$")),
        (34, ("$bitlocker$", "$luks$")),
        (36, ("SCRAM-SHA-256$", "SCRAM-SHA-1$")),
        (39, ("WPA*01*", "WPA*02*")),
        (40, ("$4$", "$8$", "$9$", "$SNMPv3$", "$snmpv3$")),
        (41, ("$keepass$",)),
        (42, ("$7z$", "$rar5$", "$zip2$", "$pkzip2$", "$pdf$", "$office$", "$bitcoin$")),
    ]
    for cls_idx, prefs in prefix_rules:
        if any(s.startswith(p) for p in prefs):
            out[cls_idx] += 6.0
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
        if len(s) - 8 == 64:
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
    elif s.startswith("$") or "::" not in s:
        out[23] = neg_inf

    for cls_idx, pattern in [
        (19, _LDAP_RE), (20, _SALTED_HEX_RE), (26, _UUID_RE),
        (31, _SAM_RE), (35, _MSSQL12_RE), (37, _PG_MD5_RE), (38, _ORACLE_RE),
    ]:
        if pattern.match(s):
            out[cls_idx] += 6.0
            if cls_idx in (19, 20, 31, 38):
                out[29] = neg_inf
        elif not (cls_idx == 20 and m_dj):
            out[cls_idx] = neg_inf

    if ":" not in s:
        out[29] = neg_inf

    if is_pure_hex and n >= 8:
        sl = s.lower()
        for sig, label in [
            ("504b0304", "ZIP / DOCX / JAR (PK\\x03\\x04)"),
            ("25504446", "PDF (%PDF)"),
            ("89504e47", "PNG image"),
            ("7f454c46", "Linux ELF binary"),
        ]:
            if sl.startswith(sig):
                notes.append(f"Starts with known file magic bytes ({label}) -- likely raw binary hex dump, not a hash!")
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
    elif not is_b64_digest:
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


def load_onnx_session() -> ort.InferenceSession:
    onnx_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hashhound.onnx")
    if not os.path.exists(onnx_path):
        print(f"Error: {onnx_path} not found!", file=sys.stderr)
        sys.exit(1)
    opts = ort.SessionOptions()
    opts.log_severity_level = 3
    return ort.InferenceSession(onnx_path, sess_options=opts, providers=["CPUExecutionProvider"])


def analyze_batch(session: ort.InferenceSession, raw_items: list[str], batch_size: int = 512, top_k: int = 3) -> list[dict]:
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
        results.append({
            "input": raw_txt.strip(),
            "normalized": work_txt,
            "length": len(work_txt),
            "entropy": round(encoded[i][1][1] * 6.0, 2),
            "type": best["type"],
            "class_id": best["class_id"],
            "confidence": best["confidence"],
            "hashcat_mode": _best_hashcat_flag(best["hashcat"], notes),
            "hashcat_all": best["hashcat"],
            "low_confidence": best["confidence"] < 0.65,
            "notes": notes,
            "top_k": top_preds,
        })
    return results


def extract_candidates(lines: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        for tok in _TOKEN_EXTRACT_RE.findall(line):
            tok = tok.strip(".,;:")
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


def print_pretty(res: dict) -> None:
    clean = res["input"]
    preview = clean if len(clean) <= 72 else clean[:69] + "..."
    print(f"\nInput:   {preview}")
    print(f"Stats:   len={res['length']} | entropy={res['entropy']:.2f} bits/char")
    for rank, pred in enumerate(res["top_k"], 1):
        if rank == 1 or pred["confidence"] >= 0.01:
            print(f"  #{rank} {pred['type']:<28} | {pred['confidence']*100:6.2f}% | Hashcat: {pred['hashcat']:<30} | {pred['description']}")
    for note in res["notes"]:
        print(f"  [*] NOTE: {note}")
    if res["low_confidence"]:
        print("  [!] LOW CONFIDENCE -- possibly malformed, truncated, or unknown format!")


def main() -> None:
    parser = argparse.ArgumentParser(description="hashhound: Neural + Forensics Hash, KDF & Secret Identifier")
    parser.add_argument("target", nargs="?", help="Hash or token string to identify (or pipe via stdin)")
    parser.add_argument("--file", "-f", help="Path to file (one hash per line, or raw log with --extract)")
    parser.add_argument("--extract", "-e", action="store_true", help="Extract candidate tokens from unstructured logs/configs")
    parser.add_argument("--json", action="store_true", help="Output results as a JSON array")
    parser.add_argument("--jsonl", action="store_true", help="Output one compact JSON object per line")
    parser.add_argument("--hashcat", action="store_true", help="Output concise '<hashcat_mode>\\t<type>\\t<conf>\\t<normalized>' lines")
    parser.add_argument("--only-hashes", action="store_true", help="Filter out Plaintext/Non-Hash and low-confidence noise")
    parser.add_argument("--min-conf", type=float, default=0.0, help="Minimum confidence threshold (0.0..1.0)")
    args = parser.parse_args()

    raw_lines: list[str] = []
    if args.file:
        with open(args.file, "r", encoding="utf-8", errors="ignore") as fh:
            raw_lines = [line.rstrip("\r\n") for line in fh if line.strip()]
    elif args.target:
        raw_lines = [args.target]
    elif not sys.stdin.isatty():
        raw_lines = [line.rstrip("\r\n") for line in sys.stdin if line.strip()]
    else:
        parser.print_help()
        sys.exit(0)

    items = extract_candidates(raw_lines) if args.extract else raw_lines
    session = load_onnx_session()
    results = analyze_batch(session, items)

    filtered = [
        r for r in results
        if r["confidence"] >= args.min_conf and not (args.only_hashes and (r["class_id"] == 30 or r["low_confidence"]))
    ]

    if args.json:
        print(json.dumps(filtered, indent=2, ensure_ascii=False))
    elif args.jsonl:
        for r in filtered:
            print(json.dumps(r, ensure_ascii=False))
    elif args.hashcat:
        for r in filtered:
            print(f"{r['hashcat_mode']}\t{r['type']}\t{r['confidence']*100:.1f}%\t{r['normalized']}")
    else:
        for r in filtered:
            print_pretty(r)


if __name__ == "__main__":
    main()
