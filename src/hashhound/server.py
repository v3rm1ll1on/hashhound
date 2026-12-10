"""Lightweight local HTTP scan daemon for Burp Suite, ZAP, and editor integrations."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys

from hashhound.engine import analyze_batch, load_onnx_session
from hashhound.forensics import extract_candidates, fast_prefilter

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB cap per HTTP response scan


def run_server(host: str = "127.0.0.1", port: int = 8765) -> None:
    session = load_onnx_session()
    try:
        from hashhound import __version__
        ver = __version__
    except Exception:
        ver = "unknown"

    class ScanHandler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args) -> None:
            sys.stderr.write(f"[hashhound-server] {self.address_string()} - {fmt % args}\n")

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "version": ver})
            else:
                self._send_json(404, {"error": "Not found. Use GET /health or POST /scan"})

        def do_POST(self) -> None:
            if self.path != "/scan":
                self._send_json(404, {"error": "Not found. Use POST /scan"})
                return

            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return
            if length <= 0 or length > MAX_BODY_BYTES:
                self._send_json(400, {"error": f"Body size must be 1..{MAX_BODY_BYTES} bytes"})
                return

            raw = self.rfile.read(length)
            ctype = (self.headers.get("Content-Type") or "").lower()
            min_conf = 0.65
            only_hashes = True
            extract = True

            if "application/json" in ctype:
                try:
                    data = json.loads(raw.decode("utf-8", errors="ignore"))
                except Exception:
                    self._send_json(400, {"error": "Invalid JSON body"})
                    return
                text = str(data.get("text", ""))
                min_conf = float(data.get("min_conf", 0.65))
                only_hashes = bool(data.get("only_hashes", True))
                extract = bool(data.get("extract", True))
            else:
                text = raw.decode("utf-8", errors="ignore")

            lines = [ln for ln in text.splitlines() if ln.strip()]
            items = fast_prefilter(extract_candidates(lines)) if extract else lines
            if not items:
                self._send_json(200, {"checked": 0, "matched": 0, "findings": []})
                return

            results = analyze_batch(session, items, batch_size=256)
            findings = [
                r for r in results
                if any("Unsigned / Truncated 2-part JWT" in n for n in r["notes"])
                or (r["confidence"] >= min_conf and not (only_hashes and (r["class_id"] == 30 or r["low_confidence"])))
            ]
            self._send_json(200, {"checked": len(results), "matched": len(findings), "findings": findings})

    httpd = ThreadingHTTPServer((host, port), ScanHandler)
    burp_ext = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hashhound_burp.py")
    print(f"hashhound v{ver} scan server listening on http://{host}:{port} (POST /scan, GET /health)", flush=True)
    if os.path.isfile(burp_ext):
        print(f"Burp extension: {burp_ext}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down hashhound server.", flush=True)
    finally:
        httpd.server_close()
