"""Regression and adversarial test suite for hashhound."""

import base64
import subprocess
import sys
from pathlib import Path

import pytest

from hashhound import __version__, identify, identify_batch
from hashhound.forensics import extract_candidates, fast_prefilter


@pytest.mark.parametrize(
    "sample, expected_type, expected_hc, expected_john",
    [
        ("$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW", "bcrypt ($2a/$2b/$2y$)", "-m 3200", "bcrypt"),
        ("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY3OA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG", "Argon2id/i/d", "N/A", "argon2"),
        ("$y$j9T$a1b2c3d4e5f6g7h8i9j0k1$9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8", "yescrypt ($y$)", "N/A", "crypt"),
        ("www-data:$apr1$9a8b7c6d$1a2b3c4d5e6f7a8b9c0d1e", "md5crypt / apr1 ($1$)", "-m 1600", "md5crypt"),
        ("solaris_adm:$md5$rounds=5000$9a8b7c6d$1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d:18400:0:99999:7:::", "md5crypt / apr1 ($1$)", "-m 3300", "SunMD5"),
        ("drupal_svc:$S$D938475610293847561029384756102938475610293847561029", "phpass ($P$/$H$)", "-m 7900", "drupal7"),
        ("S:9A8B7C6D5E4F3A2B1C0D9E8F7A6B5C4D3E2F1A0B1234567890ABCDEF1234", "Oracle 11g/12c (S:/T:)", "-m 112", "oracle11"),
        ("H:" + "9A8B7C6D5E4F3A2B" * 10, "Oracle 11g/12c (S:/T:)", "-m 12300", "oracle12c"),
        ("{X-PBKDF2}HMACSHA256:AAAnEA==:c29tZXNhbHQ=:RdescudvJCsgt3ub+b+dWRWJTmaaJObG", "LDAP {SSHA}/{SHA}/{SMD5}", "-m 12001", "PBKDF2-HMAC-SHA256"),
        ("$9$a1b2c3d4e5f6g7$h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6A7B8C", "Cisco Type 8/9 ($8$/$9$)", "-m 9300", "scrypt"),
        ("AK129a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d", "Cisco Type 8/9 ($8$/$9$)", "-m 7000", "Fortigate"),
        ("$office$*2013*100000*256*16*9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d*1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d*9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b", "Archive / Doc ($7z/$pdf$)", "-m 9600", "office"),
        ("9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b$deadbeef12345678", "Salted Raw Hash (hex:salt)", "-m 1410", "raw-sha256"),
        ("5f4dcc3b5aa765d61d8327deb882cf99:0123456789abcdef0123456789abcdef", "Salted Raw Hash (hex:salt)", "-m 10", "dynamic_0"),
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ubuntu.iso", "SHA-256 (64-Hex)", "-m 1400", "raw-sha256"),
        ("SHA256 (release.tar.gz) = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "SHA-256 (64-Hex)", "-m 1400", "raw-sha256"),
        ("0x5f4dcc3b5aa765d61d8327deb882cf99", "MD5 / NTLM (32-Hex)", "-m 0", "raw-md5"),
        ("SHA1:2jmj7l5rSw0yVb/vlWAYkK/YBwk", "SSH / Cert Fingerprint", "N/A", "N/A"),
        ("47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU", "Base64-Encoded Hash", "N/A", "N/A"),
        ("acmecorp_live_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b", "API Key / Secret Token", "N/A", "N/A"),
        ("Zx9Cv8Bn7Mm6Lk5Jh4Gf3Ds2Ap1Qw0Er9Ty8Ui7Op", "API Key / Secret Token", "N/A", "N/A"),
    ],
)
def test_known_and_subtype_formats(sample, expected_type, expected_hc, expected_john):
    res = identify(sample)
    assert res["type"] == expected_type
    assert res["hashcat_mode"] == expected_hc
    assert res["john_format"] == expected_john
    assert not res["low_confidence"]


@pytest.mark.parametrize(
    "trap",
    [
        "$2b$",
        "$2b$12$short",
        "$6$rounds=5000$short$12345",
        "$argon2id$",
        "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        "2001:db8::1",
        "2026-12-10T20:05:01Z",
        "aa:bb:cc:dd:ee:ff",
        "SGVsbG8sIHRoaXMgaXMganVzdCBhIG5vcm1hbCBiYXNlNjQgc3RyaW5nIQ==",
        "255044462d312e370a25e2e3cfd30a312030206f626a0a",
        "7f454c4602010100000000000000000002003e0001000000",
        "00000000000000000000000000000000",
        "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        "ubuntu-24.04.1-live-server-amd64.iso",
        "std::unordered_map::iterator",
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMzM3Iiwicm9sZSI6ImFkbWluIn0",
        "\u00b2\u00b2\u00b2\u00b2",
        # Web / JS / CSS / SVG / Enum / Alphabet noise traps
        "Object.getOwnPropertyNames",
        "s.resolveWith",
        "Safari/537.36",
        "Python/3.13.3",
        "AppleWebKit/537.36",
        "X-Content-Type-Options",
        "js-resourceListItem-92",
        "!1===E.hidden&&C.requestAnimationFrame?C.requestAnimationFrame",
        "wp-block-cover-image.has-background-dim.has-background-dim-10",
        "23.5-56.5T200-840h280v80H200v560h560v-280h80v280q0",
        "EV_CONNECTOR_TYPE_CCS_COMBO_1",
        "CookieV2GeolocationJsonApi",
        "KnownChildProcessBetweenAge13To16CID",
        "{continue}WP",
        "0123456789abcdef",
        "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ0123456789",
    ],
)
def test_hard_negatives_rejected(trap):
    res = identify(trap)
    assert res["type"] == "Plaintext / Non-Hash" or res["low_confidence"]


def test_unwrapping_and_hashcat_cmds():
    b64_bcrypt = base64.b64encode(b"$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW").decode()
    r_b64 = identify(b64_bcrypt)
    assert r_b64["type"] == "bcrypt ($2a/$2b/$2y$)"
    assert r_b64["hashcat_cmd"] == "hashcat -m 3200 hashes.txt wordlist.txt"

    r_krb = identify("svc_mssql:$krb5tgs$23$*svc_mssql$CORP.LOCAL$MSSQLSvc/db01.corp.local:1433*$9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    assert r_krb["hashcat_cmd"] == "hashcat -m 13100 hashes.txt wordlist.txt"

    r_sh = identify("root:$6$rounds=656000$Y8x7W6v5U4t3S2r1$9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d:19800:0:99999:7:::")
    assert r_sh["hashcat_cmd"] == "hashcat -m 1800 --username hashes.txt wordlist.txt"

    r_dj = identify("sha1$a1b2c3d4$5e884898da28047151d0e56f8dc6292773603d0d")
    assert r_dj["hashcat_cmd"] == "hashcat -m 124 --hex-salt hashes.txt wordlist.txt"


def test_extract_candidates_kv_and_urls():
    cands = extract_candidates(['SPRING_DATASOURCE_PASSWORD_HASH="$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"'])
    assert cands == ["$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"]

    url_line = (
        'redirect="https://api.example.com/v1/cb?api_key=AIzaSyCmL18misQw9KdwqGaw3zHkitj8vG6QF2Y'
        '&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
        '#access_token=Zx9Cv8Bn7Mm6Lk5Jh4Gf3Ds2Ap1Qw0Er9Ty8Ui7Op"'
    )
    url_cands = fast_prefilter(extract_candidates([url_line]))
    assert "AIzaSyCmL18misQw9KdwqGaw3zHkitj8vG6QF2Y" in url_cands
    assert "Zx9Cv8Bn7Mm6Lk5Jh4Gf3Ds2Ap1Qw0Er9Ty8Ui7Op" in url_cands
    assert any(c.startswith("eyJhbGci") for c in url_cands)


def test_utf16_bom_file_streaming(tmp_path: Path):
    utf16_file = tmp_path / "ps_dump.txt"
    utf16_file.write_bytes(
        "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW\r\n"
        "AKIAIOSFODNN7EXAMPLE\r\n".encode("utf-16")
    )
    proc = subprocess.run(
        [sys.executable, "-m", "hashhound.cli", "-f", str(utf16_file), "--hashcat", "--only-hashes"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "-m 3200\tbcrypt" in proc.stdout
    assert "AKIAIOSFODNN7EXAMPLE" in proc.stdout


def test_cli_split_dir_and_john(tmp_path: Path):
    dump = tmp_path / "mixed.log"
    dump.write_text(
        'SPRING_DATASOURCE_PASSWORD_HASH="$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"\n'
        'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n'
        'root:$y$j9T$a1b2c3d4e5f6g7h8i9j0k1$9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8:19912:0:99999:7:::\n'
        'www-data:$apr1$9a8b7c6d$1a2b3c4d5e6f7a8b9c0d1e\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "buckets"
    proc = subprocess.run(
        [sys.executable, "-m", "hashhound.cli", "-f", str(dump), "--extract", "--only-hashes", "--split-dir", str(out_dir)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Wrote 4 bucket file(s)" in proc.stdout
    assert (out_dir / "secrets.txt").exists()
    user_bucket = out_dir / "m1600_md5crypt_apr1_1_users.txt"
    assert user_bucket.exists()
    assert user_bucket.read_text(encoding="utf-8").strip() == "www-data:$apr1$9a8b7c6d$1a2b3c4d5e6f7a8b9c0d1e"
    run_sh = (out_dir / "run_hashcat.sh").read_text(encoding="utf-8")
    assert "hashcat -m 3200 m3200_bcrypt_2a_2b_2y.txt" in run_sh
    assert "hashcat -m 1600 --username m1600_md5crypt_apr1_1_users.txt" in run_sh

    proc_john = subprocess.run(
        [sys.executable, "-m", "hashhound.cli", "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW", "--john"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc_john.stdout.startswith("--format=bcrypt\t")


def test_only_category_whitelist(tmp_path: Path):
    dump = tmp_path / "mixed.txt"
    dump.write_text(
        "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW\n"
        "AKIAIOSFODNN7EXAMPLE\n"
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n",
        encoding="utf-8",
    )
    # --only secrets
    p_sec = subprocess.run(
        [sys.executable, "-m", "hashhound.cli", "-f", str(dump), "--hashcat", "--only-hashes", "--only", "secrets"],
        capture_output=True, text=True, check=True,
    )
    assert "AKIAIOSFODNN7EXAMPLE" in p_sec.stdout
    assert "$2b$12$" not in p_sec.stdout
    assert "eyJhbGci" not in p_sec.stdout

    # --only hashes
    p_hash = subprocess.run(
        [sys.executable, "-m", "hashhound.cli", "-f", str(dump), "--hashcat", "--only-hashes", "--only", "hashes"],
        capture_output=True, text=True, check=True,
    )
    assert "$2b$12$" in p_hash.stdout
    assert "AKIAIOSFODNN7EXAMPLE" not in p_hash.stdout

    # --only secrets,jwt
    p_both = subprocess.run(
        [sys.executable, "-m", "hashhound.cli", "-f", str(dump), "--hashcat", "--only-hashes", "--only", "secrets,jwt"],
        capture_output=True, text=True, check=True,
    )
    assert "AKIAIOSFODNN7EXAMPLE" in p_both.stdout
    assert "eyJhbGci" in p_both.stdout
    assert "$2b$12$" not in p_both.stdout

    # invalid --only category fails with exit code 2
    p_bad = subprocess.run(
        [sys.executable, "-m", "hashhound.cli", "-f", str(dump), "--only", "nonexistent"],
        capture_output=True, text=True,
    )
    assert p_bad.returncode == 2


def test_ignore_rules_inline_and_fail_on_find(tmp_path: Path):
    src_file = tmp_path / "app.py"
    src_file.write_text(
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        'DUMMY_TOK = "acmecorp_live_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b"\n'
        'INLINE_OK = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"  # hashhound:ignore\n',
        encoding="utf-8",
    )
    ignored_file = tmp_path / "ignored_fixture.txt"
    ignored_file.write_text(
        "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW\n",
        encoding="utf-8",
    )
    ig_file = tmp_path / ".hashhoundignore"
    ig_file.write_text(
        "# allowlist\n"
        "AKIAIOSFODNN7EXAMPLE\n"
        "re:^acmecorp_live_\n"
        "path:ignored_fixture.txt\n",
        encoding="utf-8",
    )

    # Without .hashhoundignore (run from another cwd) -> finds 2 secrets and exits 1 with --fail-on-find
    other_dir = tmp_path / "empty_cwd"
    other_dir.mkdir()
    p_fail = subprocess.run(
        [sys.executable, "-m", "hashhound.cli", "-f", str(src_file), "--extract", "--only-hashes", "--fail-on-find"],
        cwd=str(other_dir), capture_output=True, text=True,
    )
    assert p_fail.returncode == 1
    assert "AKIAIOSFODNN7EXAMPLE" in p_fail.stdout
    assert "$2b$12$" not in p_fail.stdout  # inline hashhound:ignore worked!

    # With auto-loaded .hashhoundignore (cwd=tmp_path) -> all findings ignored -> exit 0!
    p_ok = subprocess.run(
        [
            sys.executable, "-m", "hashhound.cli",
            str(src_file), str(ignored_file),
            "--extract", "--only-hashes", "--fail-on-find",
        ],
        cwd=str(tmp_path), capture_output=True, text=True,
    )
    assert p_ok.returncode == 0
    assert p_ok.stdout.strip() == ""


def test_pipe_worker_protocol_and_clean_eof():
    import json

    proc = subprocess.Popen(
        [sys.executable, "-u", "-m", "hashhound.cli", "--worker"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write(json.dumps({"cmd": "ping"}) + "\n")
        proc.stdin.flush()
        pong = json.loads(proc.stdout.readline())
        assert pong["status"] == "ok"
        assert pong["version"] == __version__

        blob = (
            'const noise = "Object.getOwnPropertyNames";\n'
            'const key = "AKIAIOSFODNN7EXAMPLE";\n'
            'const h = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";\n'
        )
        proc.stdin.write(json.dumps({"text": blob, "min_conf": 0.85, "only_hashes": True, "extract": True}) + "\n")
        proc.stdin.flush()
        res = json.loads(proc.stdout.readline())
        types = {f["type"] for f in res["findings"]}
        assert "API Key / Secret Token" in types
        assert "bcrypt ($2a/$2b/$2y$)" in types
        assert len(res["findings"]) == 2

        # Close stdin -> worker must exit cleanly with code 0 (no zombie)
        proc.stdin.close()
        assert proc.wait(timeout=5) == 0
    finally:
        if proc.poll() is None:
            proc.kill()


def test_version_and_batch():
    assert __version__ == "1.5.0"
    res = identify_batch(["d41d8cd98f00b204e9800998ecf8427e", "AKIAIOSFODNN7EXAMPLE"])
    assert len(res) == 2

    proc = subprocess.run(
        [sys.executable, "-m", "hashhound.cli", "--burp-path"],
        capture_output=True,
        text=True,
        check=True,
    )
    burp_path = Path(proc.stdout.strip())
    assert burp_path.name == "hashhound_burp.py"
    assert burp_path.is_file()
