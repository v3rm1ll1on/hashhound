"""Forensics preprocessing, hybrid constraints, candidate extraction, and Hashcat/John command builders."""

import base64
import re
import urllib.parse
import numpy as np

from hashhound.classes import HASHCAT_TO_JOHN, JOHN_FORMATS
from hashhound.features import CRYPT_SET, HEX_SET

_LDAP_RE = re.compile(r"^\{[A-Z][A-Z0-9-]{1,13}\}[A-Za-z0-9+/=:$-]{20,}$")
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
_FILENAME_EXT_RE = re.compile(
    r"\.(?:iso|img|tar|gz|tgz|bz2|xz|zip|rar|7z|log|txt|json|ya?ml|xml|csv|sql|pdf|docx?|xlsx?|exe|dll|so|bin|py|js|ts|sh|md|conf|cfg|ini|env)$",
    re.IGNORECASE,
)
_PRODUCT_VER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,24}/\d+(?:\.\d+){1,3}$")
_CODE_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$")
_CSS_SELECTOR_RE = re.compile(r"^[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)+$")
_SVG_PATH_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?[-+.,\d]*[MmLlHhVvCcSsQqTtAaZz][-+.,\dMmLlHhVvCcSsQqTtAaZz]+$")
_ENUM_CONST_RE = re.compile(r"^[A-Z0-9]+(?:[_-][A-Z0-9]+){2,}$")
_PASCAL_WORD_RE = re.compile(r"[A-Z][a-z]{3,}")
_API_KEY_CHARS_RE = re.compile(r"^[A-Za-z0-9._-]{16,128}$")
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
    (42, (
        "$7z$", "$rar5$", "$zip2$", "$pkzip2$", "$pdf$", "$office$", "$bitcoin$",
        "$ansible$", "$sshng$", "$gpg$", "$DPAPI$", "$dpapimk$", "$ethereum$",
        "$electrum$", "$metamask$", "$mozilla$", "$pfx$", "$dmg$", "$1password$",
        "$cloudkeychain$", "$lastpass$",
    ), 30),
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


def _is_alpha_constant(s: str) -> bool:
    sl = s.lower()
    return (
        (len(s) >= 12 and s == "".join(sorted(s)))
        or "abcdefghijk" in sl
        or "pqrstuvwxyz" in sl
        or "0123456789" in s
    )


def _check_base64_digest(s: str) -> tuple[bool, bool]:
    if len(s) < 20 or all(c in HEX_SET for c in s) or _is_alpha_constant(s):
        return False, False
    raw = b""
    if len(s) % 4 == 0 and _B64_RE.match(s):
        try:
            raw = base64.b64decode(s, validate=True)
        except Exception:
            return False, False
    elif len(s) in _B64URL_DIGEST_LENS and _B64URL_RE.match(s):
        # Unpadded Base64URL: require >=2 digits + >=4 uppercase + lowercase to avoid camelCase/kebab-case IDs
        if (
            sum("0" <= c <= "9" for c in s) < 2
            or sum("A" <= c <= "Z" for c in s) < 4
            or not any("a" <= c <= "z" for c in s)
        ):
            return False, False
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


def preprocess_input(raw_text: str) -> tuple[str, list[str]]:
    """Normalize and unwrap URL-encoded, Base64-wrapped, shadow, checksum, 0x, and double-hex inputs."""
    notes: list[str] = []
    s = raw_text.strip().strip('"').strip("'")

    if _URL_ENC_RE.search(s):
        decoded = urllib.parse.unquote(s)
        if decoded != s:
            notes.append(f"URL-decoded input before analysis -> '{decoded[:64]}'")
            s = decoded

    # 1-stage Base64 unwrap for Base64-wrapped MCF/JWT/LDAP/Hex hashes (non-recursive)
    if len(s) >= 24 and len(s) % 4 == 0 and not all(c in HEX_SET for c in s) and _B64_RE.match(s):
        try:
            raw_b64 = base64.b64decode(s, validate=True)
            if raw_b64 and sum(1 for b in raw_b64 if 32 <= b <= 126 or b in (9, 10, 13)) / len(raw_b64) >= 0.95:
                inner_b64 = raw_b64.decode("ascii", errors="ignore").strip()
                is_inner_hex = len(inner_b64) in (32, 40, 56, 64, 96, 128) and all(c in HEX_SET for c in inner_b64)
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
            if not (len(uname) in (32, 40, 64) and all(c in HEX_SET for c in uname)):
                notes.append(f"User:Hash leak format ('{uname}:<hash>') -> analyzing {len(hex_body)}-char hex payload")
                s = hex_body

    if len(s) in (64, 80, 128) and all(c in HEX_SET for c in s):
        try:
            raw_b = bytes.fromhex(s)
            ascii_hex_ratio = sum(1 for b in raw_b if chr(b) in HEX_SET) / len(raw_b)
            if ascii_hex_ratio >= 0.90:
                inner = raw_b.decode("ascii", errors="replace")
                notes.append(f"Double-encoded ASCII-Hex detected ({ascii_hex_ratio*100:.0f}% hex ASCII)! Inner payload: '{inner}'")
                if ascii_hex_ratio >= 0.95:
                    s = inner
        except Exception:
            pass

    return s, notes


def apply_hybrid_constraints(logits: np.ndarray, raw_text: str) -> tuple[np.ndarray, list[str]]:
    """Combine neural logits with deterministic structural guardrails and subtype notes."""
    s = raw_text.strip().strip('"').strip("'")
    notes: list[str] = []
    n = len(s)
    is_pure_hex = (n > 0 and all(c in HEX_SET for c in s))
    is_crypt = (n > 0 and all(c in CRYPT_SET for c in s))
    out = logits.astype(np.float64)
    neg_inf = -1e9

    is_sorted_alpha = _is_alpha_constant(s)
    unique_hex = len(set(s.lower())) if is_pure_hex else 0

    for cls_idx, req_len in _RAW_HEX_LENGTHS.items():
        if not is_pure_hex or n != req_len or is_sorted_alpha or (req_len >= 32 and unique_hex < 10):
            out[cls_idx] = neg_inf

    if n >= 4 and n % 2 == 0 and s.isascii() and s.isdigit() and int(s[:2]) <= 52:
        notes.append("Pure decimal digits starting with 00..52 -> could also be reversible Cisco Type 7!")

    if is_pure_hex and n in (44, 52, 92, 96) and s.startswith("0100"):
        out[8] += 2.5
        if n == 96:
            out[6] -= 2.5
    else:
        out[8] = neg_inf

    if not (s.startswith("*") and n == 41 and all(c in HEX_SET for c in s[1:])):
        out[9] = neg_inf

    is_product_ver = bool(_PRODUCT_VER_RE.match(s))
    is_code_ident = bool(_CODE_IDENT_RE.match(s))
    has_digit = any("0" <= c <= "9" for c in s)

    if not (n == 13 and is_crypt) or is_product_ver or is_code_ident or not has_digit:
        out[10] = neg_inf

    for cls_idx, prefs, min_len in _PREFIX_RULES:
        matched_pref = next((p for p in prefs if s.startswith(p)), None)
        if matched_pref is not None:
            if n >= min_len:
                out[cls_idx] += 2.5
            else:
                out[cls_idx] = neg_inf
                notes.append(f"Truncated or malformed '{matched_pref}' hash (len={n} < {min_len})")
        else:
            out[cls_idx] = neg_inf

    if s.startswith("$S$"):
        notes.append("Drupal 7 Iterated SHA-512 ($S$ -> Hashcat -m 7900)")
    elif s.startswith("$4$"):
        notes.append("Cisco IOS Type 4 SHA-256 ($4$ -> Hashcat -m 5700)")
    elif s.startswith("$9$"):
        notes.append("Cisco IOS Type 9 scrypt ($9$ -> Hashcat -m 9300)")
    elif s.startswith("$apr1$"):
        notes.append("Apache APR1 MD5 ($apr1$ -> Hashcat -m 1600)")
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
    elif s.startswith("$ansible$"):
        notes.append("Ansible Vault encrypted file ($ansible$ -> Hashcat -m 16900)")
    elif s.startswith("$sshng$"):
        notes.append("Encrypted SSH Private Key ($sshng$ -> Hashcat -m 22911 / -m 22921 / -m 22931)")
    elif s.startswith("$gpg$"):
        notes.append("GPG / OpenPGP Private Key ($gpg$ -> Hashcat -m 17010)")
    elif s.startswith(("$DPAPI$", "$dpapimk$")):
        notes.append("Windows DPAPI Masterkey ($dpapimk$ -> Hashcat -m 15300 / -m 15900)")
    elif s.startswith("$ethereum$"):
        notes.append("Ethereum Wallet ($ethereum$ -> Hashcat -m 15600 / -m 15700)")
    elif s.startswith("$electrum$"):
        notes.append("Electrum Bitcoin Wallet ($electrum$ -> Hashcat -m 16600 / -m 21700)")
    elif s.startswith("$metamask$"):
        notes.append("MetaMask Wallet ($metamask$ -> Hashcat -m 26600)")
    elif s.startswith("$mozilla$"):
        notes.append("Mozilla key3/key4.db ($mozilla$ -> Hashcat -m 26000 / -m 26100)")
    elif s.startswith("$pfx$"):
        notes.append("PKCS#12 / PFX Certificate ($pfx$ -> Hashcat -m 24410 / -m 24420)")
    elif s.startswith("$dmg$"):
        notes.append("Apple Disk Image ($dmg$ -> Hashcat -m 14700 / -m 14800)")
    elif s.startswith(("$1password$", "$cloudkeychain$")):
        notes.append("1Password Vault ($1password$ -> Hashcat -m 6600 / -m 8200)")
    elif s.startswith("$lastpass$"):
        notes.append("LastPass Vault ($lastpass$ -> Hashcat -m 6800)")
    elif s.startswith("$office$"):
        off_mode = "-m 9400" if "*2007*" in s else ("-m 9500" if "*2010*" in s else "-m 9600")
        notes.append(f"MS Office encrypted document ($office$ -> Hashcat {off_mode})")
    elif s.startswith("$rar5$"):
        notes.append("RAR5 encrypted archive ($rar5$ -> Hashcat -m 13000)")
    elif s.startswith("$pdf$"):
        notes.append("PDF encrypted document ($pdf$ -> Hashcat -m 10500)")
    elif s.startswith("$zip2$"):
        notes.append("WinZip AES archive ($zip2$ -> Hashcat -m 13600)")
    elif s.startswith("$pkzip2$"):
        notes.append("PKZIP2 archive ($pkzip2$ -> Hashcat -m 17200)")
    elif s.startswith("$luks$"):
        notes.append("Linux LUKS Disk Encryption ($luks$ -> Hashcat -m 14600 / -m 29511)")
    elif s.startswith("$krb5pa$"):
        kpa_mode = "-m 19800" if s.startswith("$krb5pa$17$") else ("-m 19900" if s.startswith("$krb5pa$18$") else "-m 7500")
        notes.append(f"Kerberos 5 AS-REQ Pre-Auth ($krb5pa$ -> Hashcat {kpa_mode})")
    elif s.startswith(("$SNMPv3$", "$snmpv3$")):
        notes.append("SNMPv3 Auth/Priv ($SNMPv3$ -> Hashcat -m 25000)")
    elif s.startswith(("$BLAKE2$", "$blake2$")):
        parts = s.split("$")
        if len(parts) >= 3 and len(parts[2]) == 64:
            notes.append("64-hex payload after $BLAKE2$ -> BLAKE2s-256 (256-bit), not BLAKE2b-512")
        if s.count("$") >= 3:
            notes.append("Salted BLAKE2b-512 ($BLAKE2$...$salt -> Hashcat -m 610 / -m 620)")
    elif s.startswith(("T:", "H:")) and _ORACLE_RE.match(s):
        notes.append("Oracle 12c (T:/H: -> Hashcat -m 12300)")

    if _WPA_16800_RE.match(s):
        out[39] = max(float(out[39]), 0.0) + 3.0
        notes.append("Legacy WPA PMKID format (hc16800 -> Hashcat -m 16800)")
    if _FORTIGATE_RE.match(s):
        out[40] = max(float(out[40]), 0.0) + 5.0
        out[28] = neg_inf
        out[30] = neg_inf
        notes.append("FortiGate FortiOS Password Hash (AK1/AK2 -> Hashcat -m 7000 / -m 26300)")

    m_cpb = _COLON_PBKDF2_RE.match(s)
    if m_cpb:
        out[21] = max(float(out[21]), 0.0) + 3.0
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
        out[20] = max(float(out[20]), 0.0) + 3.0
        out[28] = neg_inf
        alg = m_dj.group(1).lower()
        dj_map = {"sha1": "-m 124", "md5": "-m 120", "sha256": "-m 1410"}
        notes.append(f"Django legacy salted {alg.upper()} detected (Hashcat {dj_map.get(alg, '-m 124')})")

    m_ntlm = _NETNTLM_RE.match(s)
    if m_ntlm:
        g1, g2, g3 = m_ntlm.group(1), m_ntlm.group(2), m_ntlm.group(3)
        out[23] = max(float(out[23]), 0.0) + 2.5
        if sorted([len(g1), len(g2), len(g3)]) == [16, 48, 48]:
            notes.append("NetNTLMv1 detected (two 48-hex LM/NT responses -> Hashcat -m 5500, NOT -m 5600!)")
    else:
        out[23] = neg_inf

    for cls_idx, pattern in _REGEX_RULES:
        m_reg = pattern.match(s)
        if m_reg:
            out[cls_idx] += 2.5
            if cls_idx == 20 and not m_dj:
                hex_len = len(m_reg.group(1))
                salted_map = {40: ("SHA-1", "-m 110"), 64: ("SHA-256", "-m 1410"), 128: ("SHA-512", "-m 1710")}
                if hex_len in salted_map:
                    alg_lbl, hc_m = salted_map[hex_len]
                    notes.append(f"Salted {alg_lbl} ({hex_len}-hex -> Hashcat {hc_m})")
            if cls_idx in (19, 20, 31, 38):
                out[29] = neg_inf
        elif not (cls_idx == 20 and m_dj):
            out[cls_idx] = neg_inf

    if not _SSH_FP_RE.match(s):
        out[29] = neg_inf

    if (
        not _API_KEY_CHARS_RE.match(s)
        or not has_digit
        or is_sorted_alpha
        or _FILENAME_EXT_RE.search(s)
        or is_product_ver
        or is_code_ident
        or _CSS_SELECTOR_RE.match(s)
        or _SVG_PATH_RE.match(s)
        or _ENUM_CONST_RE.match(s)
        or len(_PASCAL_WORD_RE.findall(s)) >= 3
    ):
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
        out[25] = max(float(out[25]), 0.0) + 3.0
        notes.append("5-part JWE (JSON Web Encryption: header.enc_key.iv.ciphertext.tag)")
    elif s.startswith(_JWT_PREFIXES) and s.count(".") == 1:
        out[25] = neg_inf
        out[28] = neg_inf
        notes.append("Unsigned / Truncated 2-part JWT detected (missing .signature / possible alg:none!)")
    elif not (s.startswith(_JWT_PREFIXES) and s.count(".") == 2):
        out[25] = neg_inf

    is_b64_digest, is_b64_ascii = _check_base64_digest(s)
    if is_b64_ascii:
        out[27] = neg_inf
        out[30] += 3.0
    elif is_b64_digest:
        out[27] = max(float(out[27]), 0.0) + 2.5
    else:
        out[27] = neg_inf

    return out, notes


def best_hashcat_flag(base_mode: str, notes: list[str]) -> str:
    for note in notes:
        m = _HC_MODE_RE.search(note)
        if m:
            return m.group(0)
    m = _HC_MODE_RE.search(base_mode)
    return m.group(0) if m else "N/A"


def best_john_format(class_id: int, hc_mode: str) -> str:
    if hc_mode in HASHCAT_TO_JOHN:
        return HASHCAT_TO_JOHN[hc_mode]
    return JOHN_FORMATS.get(class_id, "N/A")


def build_hashcat_cmd(hc_mode: str, class_id: int, work_txt: str, notes: list[str], target_file: str = "hashes.txt") -> str:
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
        if len(salt) >= 8 and len(salt) % 2 == 0 and all(c in HEX_SET for c in salt):
            parts.append("--hex-salt")
    parts.extend([target_file, "wordlist.txt"])
    return " ".join(parts)


_URL_OR_PATH_RE = re.compile(r"^(?:https?://|wss?://|//|/)", re.IGNORECASE)


def fast_prefilter(items: list[str]) -> list[str]:
    """Drop obvious HTML/JS/CSS non-hash tokens in microseconds before ONNX inference."""
    kept: list[str] = []
    for s in items:
        n = len(s)
        if n < 8 or n > 4096:
            continue
        if _URL_OR_PATH_RE.match(s):
            continue
        # Must contain at least one digit OR a structural hash/token delimiter ($, :, {, *, =)
        has_sig = False
        for c in s:
            if ("0" <= c <= "9") or c in "$:{*=":
                has_sig = True
                break
        if not has_sig:
            continue
        if s.startswith(_JWT_PREFIXES) and "." in s:
            kept.append(s)
            continue
        if (
            _CODE_IDENT_RE.match(s)
            or _CSS_SELECTOR_RE.match(s)
            or _SVG_PATH_RE.match(s)
            or _PRODUCT_VER_RE.match(s)
            or _FILENAME_EXT_RE.search(s)
        ):
            continue
        kept.append(s)
    return kept


def _extract_url_query_values(url_tok: str) -> list[str]:
    """Extract parameter values from URL query strings (?k=v&...) and OAuth fragments (#access_token=...)."""
    vals: list[str] = []
    try:
        parsed = urllib.parse.urlsplit(url_tok)
        for part in (parsed.query, parsed.fragment):
            if part and "=" in part:
                for _, v in urllib.parse.parse_qsl(part, keep_blank_values=False):
                    v = v.strip("\"'.,;")
                    if len(v) >= 8:
                        vals.append(v)
    except Exception:
        pass
    return vals


def extract_candidates(lines: list[str], seen: set[str] | None = None) -> list[str]:
    """Tokenize unstructured logs/configs/JSON/URLs and extract deduplicated candidate strings."""
    if seen is None:
        seen = set()
    out: list[str] = []
    for line in lines:
        for tok in _TOKEN_EXTRACT_RE.findall(line):
            tok = tok.strip(".,;")
            if tok.endswith(":") and not tok.endswith("::"):
                tok = tok[:-1]
            if tok.endswith("=") and not _B64_RE.match(tok):
                continue

            # Extract embedded secrets/JWTs from URL query strings & OAuth fragments
            if _URL_OR_PATH_RE.match(tok) and ("?" in tok or "#" in tok) and "=" in tok:
                for qv in _extract_url_query_values(tok):
                    if qv not in seen:
                        seen.add(qv)
                        out.append(qv)
                continue

            m_kv = _KEY_VAL_RE.match(tok)
            if m_kv and not _B64_RE.match(tok):
                cand = m_kv.group(1).strip("\"'")
            else:
                cand = tok
            if len(cand) >= 8 and cand not in seen:
                seen.add(cand)
                out.append(cand)
    return out
