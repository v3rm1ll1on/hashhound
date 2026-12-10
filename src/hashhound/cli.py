"""hashhound CLI entrypoint: streaming hash/KDF/secret identification, Hashcat/John output, and bucket splitting."""

import argparse
from collections import Counter
import json
import os
import re
import sys

# Re-export core symbols for backwards compatibility
from hashhound.classes import HASH_CLASSES
from hashhound.engine import _softmax, analyze_batch, load_onnx_session
from hashhound.features import encode_string
from hashhound.filters import IgnoreRules, VALID_CATEGORIES, matches_only_categories, parse_only_categories
from hashhound.forensics import (
    apply_hybrid_constraints,
    build_hashcat_cmd,
    extract_candidates,
    preprocess_input as _preprocess_input,
)

__all__ = [
    "HASH_CLASSES",
    "analyze_batch",
    "apply_hybrid_constraints",
    "encode_string",
    "extract_candidates",
    "load_onnx_session",
    "main",
]


def _use_color(args: argparse.Namespace) -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if args.json or args.jsonl or args.hashcat or args.john or args.cmd:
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
    print(f"Stats:   len={res['length']} | entropy={res['entropy']:.2f} bits/char | John: {res['john_format']}")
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


def _detect_file_encoding(path: str) -> str:
    try:
        with open(path, "rb") as bf:
            head = bf.read(3)
        if head.startswith((b"\xff\xfe", b"\xfe\xff")):
            return "utf-16"
        if head.startswith(b"\xef\xbb\xbf"):
            return "utf-8-sig"
    except OSError:
        pass
    return "utf-8"


def _stream_file(path: str, chunk_size: int, ignore_rules: IgnoreRules | None = None):
    if ignore_rules is not None and ignore_rules.is_ignored_path(path):
        return
    enc = _detect_file_encoding(path)
    with open(path, "r", encoding=enc, errors="ignore") as fh:
        buf: list[str] = []
        for line in fh:
            s = line.rstrip("\r\n")
            if s.strip() and not (ignore_rules is not None and ignore_rules.is_ignored_line(s)):
                buf.append(s)
                if len(buf) >= chunk_size:
                    yield buf
                    buf = []
        if buf:
            yield buf


def _iter_input_chunks(args: argparse.Namespace, chunk_size: int = 256, ignore_rules: IgnoreRules | None = None):
    for fpath in args.file:
        yield from _stream_file(fpath, chunk_size, ignore_rules=ignore_rules)

    if args.targets:
        raw_buf: list[str] = []
        for t in args.targets:
            if _is_existing_file(t):
                if raw_buf:
                    yield raw_buf
                    raw_buf = []
                yield from _stream_file(t, chunk_size, ignore_rules=ignore_rules)
            else:
                if not (ignore_rules is not None and ignore_rules.is_ignored_line(t)):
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
            if s.strip() and not (ignore_rules is not None and ignore_rules.is_ignored_line(s)):
                buf.append(s)
                if len(buf) >= chunk_size:
                    yield buf
                    buf = []
        if buf:
            yield buf


_NOTE_USER_RE = re.compile(r"^(?:Shadow/htpasswd entry|User:Hash leak format) \('([^']+):<hash>'\)")


def _extract_username(res: dict) -> str:
    if res["class_id"] in (24, 32, 33):
        return ""
    for note in res["notes"]:
        m = _NOTE_USER_RE.match(note)
        if m:
            return m.group(1)
    return ""


def _bucket_filename(res: dict, has_username: bool = False) -> str:
    hc = res["hashcat_mode"]
    if hc != "N/A":
        mode_num = hc.replace("-m", "").strip()
        slug = re.sub(r"[^a-z0-9]+", "_", res["type"].lower()).strip("_")[:24]
        suffix = "_users" if has_username else ""
        return f"m{mode_num}_{slug}{suffix}.txt"
    if res["class_id"] == 28:
        return "secrets.txt"
    slug = re.sub(r"[^a-z0-9]+", "_", res["type"].lower()).strip("_")[:28] or "other"
    return f"other_{slug}.txt"


class _SplitBucketWriter:
    """Writes deduplicated normalized hashes into per-mode bucket files plus run_hashcat.sh."""

    def __init__(self, out_dir: str) -> None:
        self.out_dir = out_dir
        os.makedirs(out_dir, exist_ok=True)
        self._seen: dict[str, set[str]] = {}
        self._handles: dict[str, object] = {}
        self._cmds: dict[str, str] = {}

    def add(self, res: dict) -> None:
        if res["class_id"] == 30 or res["low_confidence"]:
            return
        uname = _extract_username(res)
        has_user = bool(uname) and res["hashcat_mode"] != "N/A"
        fname = _bucket_filename(res, has_username=has_user)
        seen_set = self._seen.setdefault(fname, set())
        val = f"{uname}:{res['normalized']}" if has_user else res["normalized"]
        if val in seen_set:
            return
        seen_set.add(val)
        if fname not in self._handles:
            self._handles[fname] = open(os.path.join(self.out_dir, fname), "w", encoding="utf-8", newline="\n")
        self._handles[fname].write(val + "\n")
        if res["hashcat_mode"] != "N/A" and fname not in self._cmds:
            self._cmds[fname] = build_hashcat_cmd(
                res["hashcat_mode"], res["class_id"], res["normalized"], res["notes"], target_file=fname
            )

    def close(self) -> int:
        for fh in self._handles.values():
            fh.close()
        if self._cmds:
            script_path = os.path.join(self.out_dir, "run_hashcat.sh")
            with open(script_path, "w", encoding="utf-8", newline="\n") as sh:
                sh.write("#!/usr/bin/env bash\n# Auto-generated by hashhound --split-dir\nset -euo pipefail\nWORDLIST=\"${1:-wordlist.txt}\"\n\n")
                for fname, cmd in self._cmds.items():
                    sh.write(cmd.replace("wordlist.txt", "\"$WORDLIST\"") + "\n")
        return len(self._handles)


def main() -> None:
    parser = argparse.ArgumentParser(description="hashhound: Neural + Forensics Hash, KDF & Secret Identifier")
    parser.add_argument("-V", "--version", action="version", version=f"hashhound {_get_version()}")

    g_in = parser.add_argument_group("Input")
    g_in.add_argument("targets", nargs="*", help="Hash/token strings or file paths (or pipe via stdin)")
    g_in.add_argument("--file", "-f", action="append", default=[], help="Read inputs from file (repeatable)")
    g_in.add_argument("--extract", "-e", action="store_true", help="Extract candidates from unstructured logs/configs/URLs")

    g_flt = parser.add_argument_group("Filtering & CI")
    g_flt.add_argument("--only-hashes", action="store_true", help="Exclude Plaintext/Non-Hash and low-confidence noise")
    g_flt.add_argument("--only", metavar="CATS", help=f"Whitelist categories (comma-separated: {', '.join(VALID_CATEGORIES)})")
    g_flt.add_argument("--min-conf", type=float, default=0.0, help="Minimum confidence threshold (0.0..1.0)")
    g_flt.add_argument("--ignore", action="append", default=[], metavar="FILE", help="Allowlist file (exact values, re:regex, path:glob; auto-loads .hashhoundignore)")
    g_flt.add_argument("--fail-on-find", action="store_true", help="Exit with code 1 if any finding matches (for CI / pre-commit)")

    g_out = parser.add_argument_group("Output")
    g_out.add_argument("--hashcat", action="store_true", help="Clean TSV '<hashcat_mode>\\t<type>\\t<conf>\\t<normalized>'")
    g_out.add_argument("--john", action="store_true", help="Clean TSV '<john_format>\\t<type>\\t<conf>\\t<normalized>'")
    g_out.add_argument("--cmd", action="store_true", help="Output deduplicated ready-to-run Hashcat commands")
    g_out.add_argument("--split-dir", metavar="DIR", help="Write per-mode hash buckets & run_hashcat.sh into DIR")
    g_out.add_argument("--json", action="store_true", help="Output results as a JSON array")
    g_out.add_argument("--jsonl", action="store_true", help="Output one compact JSON object per line")
    g_out.add_argument("--summary", "--stats", dest="summary", action="store_true", help="Print batch summary statistics")

    g_srv = parser.add_argument_group("Burp Suite / Server")
    g_srv.add_argument("--serve", action="store_true", help="Run local HTTP scan server (127.0.0.1:8765)")
    g_srv.add_argument("--host", default="127.0.0.1", help="Bind host for --serve (default: 127.0.0.1)")
    g_srv.add_argument("--port", type=int, default=8765, help="Bind port for --serve (default: 8765)")
    g_srv.add_argument("--burp-path", action="store_true", help="Print path to the bundled Burp Suite extension")

    args = parser.parse_args()

    if args.burp_path:
        print(os.path.join(os.path.dirname(os.path.abspath(__file__)), "hashhound_burp.py"))
        return

    if args.serve:
        from hashhound.server import run_server
        run_server(host=args.host, port=args.port)
        return

    if not args.file and not args.targets and sys.stdin.isatty():
        parser.print_help()
        sys.exit(0)

    try:
        only_cats = parse_only_categories(args.only)
    except ValueError as exc:
        parser.error(str(exc))

    ignore_rules = IgnoreRules.from_cli(args.ignore)
    session = None
    color = _use_color(args)
    seen: set[str] = set()
    seen_cmds: set[str] = set()
    all_json_results: list[dict] = []
    splitter = _SplitBucketWriter(args.split_dir) if args.split_dir else None

    total_checked = 0
    total_shown = 0
    low_conf_count = 0
    type_counts: Counter[str] = Counter()

    try:
        for chunk in _iter_input_chunks(args, chunk_size=256, ignore_rules=ignore_rules):
            items = extract_candidates(chunk, seen=seen) if args.extract else chunk
            if not items:
                continue
            results = analyze_batch(session, items, batch_size=256)
            total_checked += len(results)
            filtered = [
                r for r in results
                if r["confidence"] >= args.min_conf
                and not (args.only_hashes and (r["class_id"] == 30 or r["low_confidence"]))
                and matches_only_categories(r, only_cats)
                and not ignore_rules.is_ignored_result(r)
            ]
            total_shown += len(filtered)
            for r in filtered:
                type_counts[r["type"]] += 1
                if r["low_confidence"]:
                    low_conf_count += 1
                if splitter is not None:
                    splitter.add(r)

            if args.json:
                all_json_results.extend(filtered)
            elif args.jsonl and filtered:
                sys.stdout.write("\n".join(json.dumps(r, ensure_ascii=False) for r in filtered) + "\n")
                sys.stdout.flush()
            elif args.hashcat and filtered:
                sys.stdout.write(
                    "\n".join(
                        f"{r['hashcat_mode']}\t{r['type']}\t{r['confidence']*100:.1f}%\t{r['normalized']}"
                        for r in filtered
                    )
                    + "\n"
                )
                sys.stdout.flush()
            elif args.john and filtered:
                sys.stdout.write(
                    "\n".join(
                        f"{('--format=' + r['john_format']) if r['john_format'] != 'N/A' else 'N/A'}\t{r['type']}\t{r['confidence']*100:.1f}%\t{r['normalized']}"
                        for r in filtered
                    )
                    + "\n"
                )
                sys.stdout.flush()
            elif args.cmd and filtered:
                new_cmds = []
                for r in filtered:
                    cmd = r["hashcat_cmd"]
                    if cmd and cmd not in seen_cmds:
                        seen_cmds.add(cmd)
                        new_cmds.append(cmd)
                if new_cmds:
                    sys.stdout.write("\n".join(new_cmds) + "\n")
                    sys.stdout.flush()
            elif not args.split_dir:
                for r in filtered:
                    print_pretty(r, color=color)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except Exception:
            pass
        sys.exit(0)
    finally:
        n_buckets = splitter.close() if splitter is not None else 0

    if args.json:
        print(json.dumps(all_json_results, indent=2, ensure_ascii=False))

    if args.split_dir:
        out_stream = sys.stderr if (args.json or args.jsonl or args.hashcat or args.john or args.cmd) else sys.stdout
        print(f"Wrote {n_buckets} bucket file(s) -> {args.split_dir}", file=out_stream)

    if args.summary:
        out_stream = sys.stderr if (args.json or args.jsonl or args.hashcat or args.john or args.cmd) else sys.stdout
        top_str = " | ".join(f"{k}: {v:,}" for k, v in type_counts.most_common(8)) or "none"
        print("\n=== Summary ===", file=out_stream)
        print(f"Checked: {total_checked:,} | Shown: {total_shown:,} | Low Confidence: {low_conf_count:,}", file=out_stream)
        print(f"Top types: {top_str}", file=out_stream)

    if args.fail_on_find and total_shown > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
