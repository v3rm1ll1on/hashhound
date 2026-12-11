"""Persistent stdin/stdout JSONL worker for zero-port Burp Suite integration."""

import json
import sys

from hashhound.engine import analyze_batch, load_onnx_session
from hashhound.forensics import extract_candidates, fast_prefilter


def run_worker() -> None:
    """
    Read one JSON request per line from stdin, write one JSON response per line to stdout.
    Exits cleanly on stdin EOF (when Burp closes or unloads the extension) -> zero zombies.
    """
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="ignore")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    try:
        from hashhound import __version__
        ver = __version__
    except Exception:
        ver = "unknown"

    session = load_onnx_session()

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except Exception:
            sys.stdout.write(json.dumps({"error": "Invalid JSON"}) + "\n")
            sys.stdout.flush()
            continue

        if data.get("cmd") == "ping":
            sys.stdout.write(json.dumps({"status": "ok", "version": ver}) + "\n")
            sys.stdout.flush()
            continue

        text = str(data.get("text", ""))
        min_conf = float(data.get("min_conf", 0.85))
        only_hashes = bool(data.get("only_hashes", True))
        extract = bool(data.get("extract", True))

        lines = [ln for ln in text.splitlines() if ln.strip()]
        items = fast_prefilter(extract_candidates(lines)) if extract else lines
        if not items:
            sys.stdout.write(json.dumps({"checked": 0, "matched": 0, "findings": []}) + "\n")
            sys.stdout.flush()
            continue

        results = analyze_batch(session, items, batch_size=256)
        findings = [
            r for r in results
            if any("Unsigned / Truncated 2-part JWT" in n for n in r["notes"])
            or (r["confidence"] >= min_conf and not (only_hashes and (r["class_id"] == 30 or r["low_confidence"])))
        ]
        sys.stdout.write(
            json.dumps({"checked": len(results), "matched": len(findings), "findings": findings}, ensure_ascii=False)
            + "\n"
        )
        sys.stdout.flush()
