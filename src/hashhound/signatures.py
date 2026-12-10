"""
Stage-1 data-driven Hashcat signature catalog.
Covers 120+ unambiguous structured Hashcat formats (vaults, wallets, disk encryption,
enterprise auth, archives, and modern KDFs) in < 0.05 ms before ONNX neural inference.
"""

import re

# (prefix_or_prefixes, min_len, class_id_category, type_name, hashcat_mode, john_format, description)
# class_id_category maps to existing semantic buckets for --only / Burp filters:
#   42 = Archive / Vault / Wallet / Disk, 32 = Kerberos/AD, 36 = DB/SCRAM, 22 = scrypt, 21 = PBKDF2, 0 = CRC32
_PREFIX_CATALOG: tuple[tuple[tuple[str, ...], int, int, str, str, str, str], ...] = (
    # --- Enterprise / AD / Network Auth ---
    (("$DPAPImk$1",), 120, 31, "DPAPI Masterkey v1", "-m 15300", "DPAPI", "Windows DPAPI masterkey file v1"),
    (("$DPAPImk$2",), 120, 31, "DPAPI Masterkey v2", "-m 15900", "DPAPI", "Windows DPAPI masterkey file v2 (AD)"),
    (("$DPAPI$", "$dpapimk$"), 60, 31, "Windows DPAPI Masterkey", "-m 15300 / -m 15900", "DPAPI", "Windows DPAPI masterkey"),
    (("$WINHELLO$",), 100, 31, "Windows Hello PIN/Pass", "-m 28100", "N/A", "Windows Hello PIN/Password"),
    (("$krb5db$17$",), 40, 32, "Kerberos 5 DB (etype 17)", "-m 28800", "krb5-17", "Kerberos 5 etype 17 database hash"),
    (("$krb5db$18$",), 40, 32, "Kerberos 5 DB (etype 18)", "-m 28900", "krb5-18", "Kerberos 5 etype 18 database hash"),
    (("$AWS-Sig-v4$",), 60, 42, "AWS4-HMAC-SHA256", "-m 28700", "N/A", "Amazon AWS Signature v4"),
    (("$racf$",), 20, 31, "IBM RACF", "-m 8500", "RACF", "IBM z/OS RACF password hash"),
    (("$cram_md5$",), 40, 40, "CRAM-MD5", "-m 10200", "CRAM-MD5", "CRAM-MD5 challenge-response"),
    (("$postgres$",), 40, 36, "PostgreSQL CRAM (MD5)", "-m 11100", "postgres", "PostgreSQL CRAM-MD5 auth"),
    (("$mysqlna$",), 40, 36, "MySQL CRAM (SHA1)", "-m 11200", "mysqlna", "MySQL Network Auth SHA1"),
    (("$mysql$A$",), 60, 36, "MySQL $A$ (sha256crypt)", "-m 7401", "sha256crypt", "MySQL caching_sha2_password ($A$)"),
    (("$sip$",), 50, 40, "SIP Digest Auth (MD5)", "-m 11400", "SIP", "SIP digest authentication"),
    (("$tacacs-plus$",), 30, 40, "TACACS+", "-m 16100", "tacacs-plus", "Cisco TACACS+ authentication"),
    (("$xmpp-scram$",), 50, 36, "XMPP SCRAM-SHA-1", "-m 23200", "scram", "XMPP SCRAM PBKDF2-SHA1"),
    (("$radmin3$",), 60, 40, "Radmin3", "-m 29200", "radmin3", "Radmin 3 remote admin hash"),
    (("$sntp-ms$",), 50, 40, "MS SNTP", "-m 31300", "N/A", "Microsoft SNTP authentication"),
    (("$knx-ip-secure-device-authentication-code$",), 60, 40, "KNX IP Secure", "-m 25900", "N/A", "KNX IP Secure device auth"),
    (("$solarwinds$0$",), 50, 40, "SolarWinds Orion", "-m 21500", "N/A", "SolarWinds Orion v1 password"),
    (("$solarwinds$1$",), 50, 40, "SolarWinds Orion v2", "-m 21501", "N/A", "SolarWinds Orion v2 password"),
    (("$teamspeak$3$",), 50, 42, "TeamSpeak 3 Channel", "-m 28300", "N/A", "TeamSpeak 3 channel hash"),
    (("$mongodb-scram$",), 50, 36, "MongoDB SCRAM", "-m 24100 / -m 24200", "mongodb-scram", "MongoDB ServerKey SCRAM"),

    # --- Vaults, Password Managers & Keys ---
    (("$ansible$",), 40, 42, "Ansible Vault", "-m 16900", "ansible", "Ansible Vault encrypted secret"),
    (("$sshng$",), 40, 42, "SSH Private Key ($sshng$)", "-m 22911 / -m 22921 / -m 22931", "SSH", "Encrypted OpenSSH/RSA/DSA/EC key"),
    (("$gpg$",), 40, 42, "GPG / OpenPGP Key", "-m 17010", "gpg", "GPG encrypted private key"),
    (("$PEM$1$",), 60, 42, "PKCS#8 PEM (SHA1)", "-m 24410", "PEM", "PKCS#8 Private Key PBKDF2-SHA1"),
    (("$PEM$2$",), 60, 42, "PKCS#8 PEM (SHA256)", "-m 24420", "PEM", "PKCS#8 Private Key PBKDF2-SHA256"),
    (("$pfx$",), 40, 42, "PKCS#12 / PFX", "-m 24410 / -m 24420", "pfx", "PKCS#12 / PFX certificate"),
    (("$jksprivk$",), 50, 42, "Java KeyStore (JKS)", "-m 15500", "keystore", "JKS Java Key Store Private Key"),
    (("$bitwarden$",), 50, 42, "Bitwarden Vault", "-m 23400", "Bitwarden", "Bitwarden password manager vault"),
    (("$1password$", "$cloudkeychain$"), 40, 42, "1Password Vault", "-m 6600 / -m 8200", "1password", "1Password vault"),
    (("$lastpass$",), 40, 42, "LastPass Vault", "-m 6800", "lastpass", "LastPass password manager"),
    (("$mozilla$",), 40, 42, "Mozilla key3/key4.db", "-m 26000 / -m 26100", "mozilla", "Mozilla Firefox/Thunderbird DB"),
    (("$keychain$",), 50, 42, "Apple Keychain", "-m 23100", "keychain", "macOS Apple Keychain"),
    (("$ASN$",), 40, 42, "Apple Secure Notes", "-m 16200", "notes", "Apple Secure Notes"),
    (("$uido$",), 50, 42, "iPhone Passcode", "-m 26500", "N/A", "iPhone UID key + System Keybag"),
    (("$itunes_backup$",), 60, 42, "iTunes Backup", "-m 14800 / -m 14700", "itunes-backup", "Apple iTunes encrypted backup"),
    (("$ab$",), 60, 42, "Android Backup", "-m 18900", "androidbackup", "Android ADB encrypted backup"),
    (("$telegram$0$",), 50, 42, "Telegram Mobile Passcode", "-m 22301", "telegram", "Telegram Mobile SHA256 passcode"),
    (("$telegram$1$",), 60, 42, "Telegram Desktop (<2.1)", "-m 22600", "telegram", "Telegram Desktop PBKDF2-SHA1"),
    (("$telegram$2$",), 60, 42, "Telegram Desktop (>=2.1)", "-m 24500", "telegram", "Telegram Desktop PBKDF2-SHA512"),

    # --- Crypto Wallets ---
    (("$ethereum$",), 40, 42, "Ethereum Wallet", "-m 15600 / -m 15700", "ethereum", "Ethereum keystore wallet"),
    (("$electrum$",), 40, 42, "Electrum Wallet", "-m 16600 / -m 21700", "electrum", "Electrum Bitcoin wallet"),
    (("$metamask-short$",), 50, 42, "MetaMask Wallet (short)", "-m 26610", "metamask", "MetaMask wallet short hash"),
    (("$metamask$",), 40, 42, "MetaMask Wallet", "-m 26600", "metamask", "MetaMask browser wallet"),
    (("$blockchain$v2$",), 60, 42, "Blockchain.com Wallet v2", "-m 15200", "blockchain", "Blockchain My Wallet v2"),
    (("$blockchain$",), 60, 42, "Blockchain.com Wallet", "-m 12700", "blockchain", "Blockchain My Wallet v1"),
    (("$multibit$1$",), 50, 42, "MultiBit Classic .key", "-m 22500", "multibit", "MultiBit Classic MD5 key"),
    (("$multibit$2$",), 50, 42, "MultiBit HD (scrypt)", "-m 22700", "multibit", "MultiBit HD wallet"),
    (("$multibit$3$",), 50, 42, "MultiBit Classic .wallet", "-m 27700", "multibit", "MultiBit Classic scrypt wallet"),
    (("$stellar$",), 50, 42, "Stargazer Stellar Wallet", "-m 25500", "N/A", "Stargazer Stellar XLM wallet"),
    (("$bisq$",), 50, 42, "Bisq Wallet (scrypt)", "-m 29800", "N/A", "Bisq decentralized exchange wallet"),

    # --- Disk, VM, Archive & Document Encryption ---
    (("$truecrypt$",), 100, 34, "TrueCrypt Volume", "-m 29311", "truecrypt", "TrueCrypt XTS volume header"),
    (("$veracrypt$",), 100, 34, "VeraCrypt Volume", "-m 29411", "veracrypt", "VeraCrypt XTS volume header"),
    (("$fvde$1$",), 50, 34, "Apple FileVault 2", "-m 16700", "fvde", "macOS FileVault 2 disk encryption"),
    (("$fvde$2$",), 50, 34, "Apple APFS Encryption", "-m 18300", "fvde", "macOS APFS disk encryption"),
    (("$ecryptfs$",), 35, 34, "Linux eCryptfs", "-m 12200", "ecryptfs", "Linux eCryptfs encrypted home"),
    (("$bcve$",), 60, 34, "BestCrypt Volume", "-m 23900", "N/A", "BestCrypt v3 volume encryption"),
    (("$dmg$",), 40, 34, "Apple DMG Image", "-m 14700 / -m 14800", "dmg", "macOS encrypted DMG"),
    (("$cryptoapi$",), 50, 34, "Linux Kernel Crypto API", "-m 14500", "N/A", "Linux Kernel Crypto API 2.4"),
    (("$vmx$",), 50, 34, "VMware VMX Encryption", "-m 27400", "vmx", "VMware VMX encrypted VM"),
    (("$vbox$",), 60, 34, "VirtualBox Encryption", "-m 27500 / -m 27600", "vbox", "VirtualBox encrypted disk"),
    (("$vbk$",), 60, 42, "Veeam VBK Backup", "-m 31200", "N/A", "Veeam encrypted backup archive"),
    (("$oldoffice$0$", "$oldoffice$1$"), 50, 42, "MS Office <=2003 (MD5)", "-m 9700", "oldoffice", "MS Office <=2003 MD5+RC4"),
    (("$oldoffice$3$", "$oldoffice$4$"), 50, 42, "MS Office <=2003 (SHA1)", "-m 9800", "oldoffice", "MS Office <=2003 SHA1+RC4"),
    (("$odf$",), 60, 42, "OpenDocument (ODF)", "-m 18400 / -m 18600", "ODF", "LibreOffice/OpenOffice ODF"),
    (("$iwork$",), 60, 42, "Apple iWork Document", "-m 23300", "iwork", "Apple Pages/Numbers/Keynote"),
    (("$RAR3$",), 40, 42, "RAR3 Archive", "-m 12500 / -m 23700 / -m 23800", "rar", "RAR3 encrypted archive"),
    (("$zip3$",), 60, 42, "SecureZIP AES", "-m 23001 / -m 23002 / -m 23003", "ZIP", "PKWARE SecureZIP AES archive"),
    (("$axcrypt_sha1$",), 40, 42, "AxCrypt 1 (SHA1)", "-m 13300", "axcrypt", "AxCrypt 1 in-memory SHA1"),
    (("$axcrypt$",), 50, 42, "AxCrypt Archive", "-m 13200 / -m 23500 / -m 23600", "axcrypt", "AxCrypt 1/2 encrypted file"),
    (("$aescrypt$",), 60, 42, "AES Crypt (SHA256)", "-m 22400", "aescrypt", "AES Crypt encrypted file"),
    (("$chacha20$",), 40, 42, "ChaCha20 Cipher", "-m 15400", "N/A", "ChaCha20 encrypted payload"),
    (("$encdv-pbkdf2$1$",), 50, 42, "ENCsecurity Datavault", "-m 29910", "N/A", "ENCsecurity Datavault PBKDF2"),
    (("$encdv-pbkdf2$3$",), 60, 42, "ENCsecurity Datavault", "-m 29920", "N/A", "ENCsecurity Datavault PBKDF2+KC"),
    (("$encdv$1$",), 35, 42, "ENCsecurity Datavault", "-m 29930", "N/A", "ENCsecurity Datavault MD5"),
    (("$encdv$3$",), 60, 42, "ENCsecurity Datavault", "-m 29940", "N/A", "ENCsecurity Datavault MD5+KC"),

    # --- Web / CMS Modular Hashes ---
    (("$episerver$",), 45, 20, "Episerver 6.x", "-m 141 / -m 1441", "episerver", "Episerver 6.x CMS hash"),
    (("$PHPS$",), 40, 20, "PHPS (MD5)", "-m 2612", "PHPS", "PHPS salted MD5 hash"),
    (("$B$",), 35, 20, "MediaWiki B Type", "-m 3711", "mediawiki", "MediaWiki type B salted MD5"),
    (("$SHA$",), 50, 20, "AuthMe SHA256", "-m 20711", "N/A", "AuthMe double-SHA256 hash"),
    (("SCRYPT:",), 40, 22, "scrypt (Hashcat format)", "-m 8900", "scrypt", "Hashcat SCRYPT:N:r:p:salt:hash"),
)

_PBKDF2_MD5_RE = re.compile(r"^md5:\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$")
_CRC32_COLON_RE = re.compile(r"^[0-9a-fA-F]{8}:[0-9a-fA-F]{8}$")
_SAP_BCODE_RE = re.compile(r"^[A-Z0-9_ ]{1,24}\$[0-9A-F]{16}$")
_SAP_PASSCODE_RE = re.compile(r"^[A-Z0-9_ ]{1,24}\$[0-9A-F]{40}$")
_HC_FIRST_MODE_RE = re.compile(r"-m\s+\d+")

# Strict self-describing MCF / KDF / Kerberos fast-path regexes (full structural validation)
_STRICT_MCF_RULES: tuple[tuple[re.Pattern[str], int, str, str, str, str, str], ...] = (
    (re.compile(r"^\$2[abyx]\$\d{2}\$[./0-9A-Za-z]{53}$"), 16, "bcrypt ($2a/$2b/$2y$)", "-m 3200", "-m 3200", "bcrypt", "Blowfish-based password KDF"),
    (re.compile(r"^\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=-]{8,}\$[A-Za-z0-9+/=-]{16,}$"), 17, "Argon2id/i/d", "N/A", "N/A (slow KDF)", "argon2", "Modern memory-hard Argon2 password hash"),
    (re.compile(r"^\$6\$(?:rounds=\d+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}$"), 14, "sha512crypt ($6$)", "-m 1800", "-m 1800", "sha512crypt", "Linux /etc/shadow SHA-512 crypt ($6$)"),
    (re.compile(r"^\$5\$(?:rounds=\d+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{43}$"), 13, "sha256crypt ($5$)", "-m 7400", "-m 7400", "sha256crypt", "Linux /etc/shadow SHA-256 crypt ($5$)"),
    (re.compile(r"^\$y\$[./0-9A-Za-z]{2,8}\$[./0-9A-Za-z]{16,}\$[./0-9A-Za-z]{32,}$"), 15, "yescrypt ($y$)", "N/A", "John: yescrypt", "crypt", "Modern Linux /etc/shadow yescrypt ($y$)"),
    (re.compile(r"^\$apr1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}$"), 12, "md5crypt / apr1 ($1$)", "-m 1600", "-m 500 / -m 1600", "md5crypt", "Apache APR1 MD5 ($apr1$)"),
    (re.compile(r"^\$1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}$"), 12, "md5crypt / apr1 ($1$)", "-m 500", "-m 500 / -m 1600", "md5crypt", "Legacy Unix MD5 crypt ($1$)"),
    (re.compile(r"^\$[PH]\$[./0-9A-Za-z]{31}$"), 11, "phpass ($P$/$H$)", "-m 400", "-m 400", "phpass", "WordPress / phpBB3 / Portable MD5 ($P$/$H$)"),
    (re.compile(r"^\$S\$[./0-9A-Za-z]{52}$"), 11, "phpass ($P$/$H$)", "-m 7900", "-m 400 / -m 7900", "drupal7", "Drupal 7 Iterated SHA-512 ($S$)"),
    (re.compile(r"^\$krb5tgs\$\d+\$.{35,}$"), 24, "Kerberos 5 TGS-REP", "-m 13100", "-m 13100", "krb5tgs", "Kerberoasting TGS-REP ticket ($krb5tgs$)"),
    (re.compile(r"^\$krb5asrep\$\d+\$.{35,}$"), 32, "Kerberos 5 AS-REP", "-m 18200", "-m 18200", "krb5asrep", "AS-REP Roasting ticket ($krb5asrep$)"),
    (re.compile(r"^\$DCC2\$\d+#[^#]+#[0-9a-fA-F]{32}$"), 33, "DCC2 / MS-Cache v2", "-m 2100", "-m 2100", "mscash2", "Windows Domain Cached Credentials ($DCC2$)"),
)


def match_stage1_signature(work_txt: str) -> dict | None:
    """
    Fast O(1)/prefix Stage-1 lookup for unambiguous structured Hashcat formats.
    Returns a metadata dict if matched, or None to fall through to ONNX neural inference.
    """
    s = work_txt.strip()
    n = len(s)
    if n < 16:
        return None

    # Fast gate: check strict self-describing MCF/KDF/Kerberos formats first, then catalog
    if s[0] == "$":
        for rx, cid, name, primary, hc_all, john_fmt, desc in _STRICT_MCF_RULES:
            if rx.match(s):
                return {
                    "class_id": cid,
                    "type": name,
                    "hashcat_mode": primary,
                    "hashcat_all": hc_all,
                    "john_format": john_fmt,
                    "description": desc,
                }
    if s[0] == "$" or s.startswith("SCRYPT:"):
        for prefixes, min_len, cid, name, hc_all, john_fmt, desc in _PREFIX_CATALOG:
            if any(s.startswith(p) for p in prefixes):
                if n < min_len:
                    return None
                # Subtype refinements where length/version distinguishes exact mode
                hc_mode_all = hc_all
                if s.startswith("$itunes_backup$*9*") or s.startswith("$itunes_backup$*8*"):
                    hc_mode_all = "-m 14700"
                elif s.startswith("$itunes_backup$*10*"):
                    hc_mode_all = "-m 14800"
                elif s.startswith("$mongodb-scram$*1*"):
                    hc_mode_all = "-m 24200"
                elif s.startswith("$mongodb-scram$*0*"):
                    hc_mode_all = "-m 24100"
                elif s.startswith("$episerver$*1*"):
                    hc_mode_all = "-m 1441"
                elif s.startswith("$episerver$*0*"):
                    hc_mode_all = "-m 141"
                elif s.startswith("$axcrypt$*2*"):
                    hc_mode_all = "-m 23500 / -m 23600"
                elif s.startswith("$axcrypt$*1*"):
                    hc_mode_all = "-m 13200"

                m = _HC_FIRST_MODE_RE.search(hc_mode_all)
                primary = m.group(0) if m else "N/A"
                return {
                    "class_id": cid,
                    "type": name,
                    "hashcat_mode": primary,
                    "hashcat_all": hc_mode_all,
                    "john_format": john_fmt,
                    "description": desc,
                }

    if _PBKDF2_MD5_RE.match(s):
        return {
            "class_id": 21,
            "type": "PBKDF2-HMAC-MD5",
            "hashcat_mode": "-m 11900",
            "hashcat_all": "-m 11900",
            "john_format": "PBKDF2-HMAC-MD5",
            "description": "PBKDF2-HMAC-MD5 (md5:iter:salt:hash)",
        }

    if _CRC32_COLON_RE.match(s):
        return {
            "class_id": 0,
            "type": "CRC32 (Hashcat)",
            "hashcat_mode": "-m 11500",
            "hashcat_all": "-m 11500",
            "john_format": "CRC32",
            "description": "Hashcat CRC32 format (crc32:iv)",
        }

    if _SAP_BCODE_RE.match(s):
        return {
            "class_id": 36,
            "type": "SAP CODVN B (BCODE)",
            "hashcat_mode": "-m 7700",
            "hashcat_all": "-m 7700 / -m 7701",
            "john_format": "sapb",
            "description": "SAP CODVN B (BCODE) password hash",
        }

    if _SAP_PASSCODE_RE.match(s):
        return {
            "class_id": 36,
            "type": "SAP CODVN F/G (PASSCODE)",
            "hashcat_mode": "-m 7800",
            "hashcat_all": "-m 7800 / -m 7801",
            "john_format": "sapg",
            "description": "SAP CODVN F/G (PASSCODE) password hash",
        }

    return None
