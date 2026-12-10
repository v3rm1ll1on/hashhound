"""
Intentionally leaky local demo web app for testing the HashHound Burp Suite extension.
Binds strictly to 127.0.0.1:5050. DO NOT expose to untrusted networks.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

HTML_HOME = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>HashHound Leaky Demo App</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 760px; margin: 40px auto; padding: 0 20px; background: #0f172a; color: #e2e8f0; }
    h1 { color: #38bdf8; }
    a { color: #7dd3fc; text-decoration: none; font-weight: 600; }
    a:hover { text-decoration: underline; }
    li { margin: 12px 0; background: #1e293b; padding: 12px 16px; border-radius: 8px; }
    code { color: #f472b6; }
  </style>
</head>
<body>
  <h1>HashHound Leaky Demo App (127.0.0.1:5050)</h1>
  <p>Browse these endpoints through Burp Suite Proxy while <code>hashhound --serve</code> is running:</p>
  <ul>
    <li><a href="/api/users">/api/users</a> &mdash; JSON leaking bcrypt, Base64-wrapped Argon2id, salted SHA-256, and /etc/shadow $6$</li>
    <li><a href="/api/config">/api/config</a> &mdash; JSON leaking AWS AKIA, Anthropic key, Stripe whsec_, custom SaaS token, and Postgres SCRAM-SHA-256</li>
    <li><a href="/static/app.js">/static/app.js</a> &mdash; JS bundle with hardcoded GitLab token, opaque bearer token, and harmless decoys</li>
    <li><a href="/debug/auth">/debug/auth</a> &mdash; 5-part JWE, OpenSSH SHA-256 fingerprint, Double-Hex MD5, and unsigned alg:none JWT cookie</li>
    <li><a href="/clean">/clean</a> &mdash; Clean page with IPv6, timestamps, Base64 text, and filenames (should produce 0 false positives!)</li>
  </ul>
  <script src="/static/app.js"></script>
</body>
</html>
"""

USERS_JSON = {
    "status": "ok",
    "timestamp": "2026-12-10T21:15:00Z",
    "users": [
        {
            "id": "550e8400-e29b-41d4-a716-446655440000",
            "username": "alice",
            "password_hash": "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
        },
        {
            "id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            "username": "bob",
            "wrapped_argon2": "JGFyZ29uMmlkJHY9MTkkbT02NTUzNix0PTMscD00JGMydHBiV1Z6WVd4ME1USXpORFUyTnpnJGE4YjdjNmQ1ZTRmM2EyYjFjMGQ5ZThmN2E2YjVjNGQzZTJmMWEwYjljOGQ3ZTZm",
            "legacy_salted": "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b$deadbeef12345678",
        },
        {
            "username": "root",
            "shadow_backup": "root:$6$rounds=656000$Y8x7W6v5U4t3S2r1$9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d:19800:0:99999:7:::",
        },
    ],
}

CONFIG_JSON = {
    "env": "staging",
    "aws_key": "AKIA" + "IOSFODNN7EXAMPLE",
    "anthropic_key": "sk-ant-" + "api03-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b",
    "stripe_webhook": "whsec_" + "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b",
    "custom_vendor": "acmecorp_live_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b",
    "pg_scram": "SCRAM-SHA-256$4096:c29tZXNhbHQxMjM0NTY=$RdescudvJCsgt3ub+b+dWRWJTmaaJObG:9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f",
}

APP_JS = (
    '\n// Frontend bundle with accidental hardcoded tokens + harmless decoys\n'
    'const BUILD_TIME = "2026-12-10T21:15:00Z";\n'
    'const SERVER_IPV6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334";\n'
    'const RELEASE_FILE = "ubuntu-24.04.1-live-server-amd64.iso";\n'
    'const BANNER_B64 = "SGVsbG8sIHRoaXMgaXMganVzdCBhIG5vcm1hbCBiYXNlNjQgc3RyaW5nIQ==";\n\n'
    'const GITLAB_RUNNER = "' + 'glrt-' + 'x9Y8z7W6v5U4t3S2r1Q0";\n'
    'const INTERNAL_BEARER = "Zx9Cv8Bn7Mm6Lk5Jh4Gf3Ds2Ap1Qw0Er9Ty8Ui7Op";\n'
    'console.log("Demo app loaded at", BUILD_TIME);\n'
)

DEBUG_AUTH_JSON = {
    "ssh_host_fp": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
    "jwe_payload": "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0..9a8b7c6d5e4f3a2b.1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d.7e8f9a0b1c2d3e4f",
    "double_hex_md5": "3564343134303261626334623261373662393731396439313130313763353932",
    "valid_jwt": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
}

CLEAN_JSON = {
    "message": "Nothing sensitive here!",
    "ipv6": "2001:db8::1",
    "mac": "aa:bb:cc:dd:ee:ff",
    "timestamp": "2026-12-10T21:15:00+01:00",
    "b64_text": "VGhpcyBpcyBub3QgYSBoYXNoLCBqdXN0IGJhc2U2NCB0ZXh0IQ==",
    "zero_placeholder": "00000000000000000000000000000000",
    "eth_public_wallet": "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
    "truncated_prefix": "$2b$12$short",
    "pdf_magic_hex": "255044462d312e370a25e2e3cfd30a382030206f626a0a",
}


class LeakyHandler(BaseHTTPRequestHandler):
    def _send(self, ctype: str, body: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/":
            self._send("text/html; charset=utf-8", HTML_HOME.encode("utf-8"))
        elif self.path == "/api/users":
            self._send("application/json", json.dumps(USERS_JSON, indent=2).encode("utf-8"))
        elif self.path == "/api/config":
            self._send("application/json", json.dumps(CONFIG_JSON, indent=2).encode("utf-8"))
        elif self.path == "/static/app.js":
            self._send("application/javascript", APP_JS.encode("utf-8"))
        elif self.path == "/debug/auth":
            self._send(
                "application/json",
                json.dumps(DEBUG_AUTH_JSON, indent=2).encode("utf-8"),
                extra_headers={
                    "Set-Cookie": "session=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMzM3In0.; Path=/"
                },
            )
        elif self.path == "/clean":
            self._send("application/json", json.dumps(CLEAN_JSON, indent=2).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 5050), LeakyHandler)
    print("Leaky Demo App listening on http://127.0.0.1:5050 (Ctrl+C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped demo app.")
    finally:
        srv.server_close()
