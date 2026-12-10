"""Category whitelisting (--only) and allowlist/ignore rules (--ignore, .hashhoundignore, inline)."""

import fnmatch
import os
import re

VALID_CATEGORIES = ("secrets", "jwt", "hashes", "kdf", "crackable", "ad")

_KDF_IDS = {10, 11, 12, 13, 14, 15, 16, 17, 21, 22}
_AD_IDS = {23, 24, 31, 32, 33}
_NON_HASH_IDS = {25, 26, 28, 29, 30}


def parse_only_categories(raw: str | None) -> set[str]:
    if not raw:
        return set()
    cats = {c.strip().lower() for c in raw.split(",") if c.strip()}
    unknown = cats - set(VALID_CATEGORIES)
    if unknown:
        raise ValueError(
            f"Unknown --only category: {', '.join(sorted(unknown))}. "
            f"Valid options: {', '.join(VALID_CATEGORIES)}"
        )
    return cats


def matches_only_categories(res: dict, categories: set[str]) -> bool:
    if not categories:
        return True
    cid = res["class_id"]
    is_alg_none = any("Unsigned / Truncated 2-part JWT" in n for n in res.get("notes", ()))
    if "secrets" in categories and cid == 28:
        return True
    if "jwt" in categories and (cid == 25 or is_alg_none):
        return True
    if "hashes" in categories and cid not in _NON_HASH_IDS:
        return True
    if "kdf" in categories and cid in _KDF_IDS:
        return True
    if "ad" in categories and cid in _AD_IDS:
        return True
    if "crackable" in categories and (res["hashcat_mode"] != "N/A" or res["john_format"] != "N/A"):
        return True
    return False


class IgnoreRules:
    """Allowlist rules loaded from --ignore files and optional .hashhoundignore in CWD."""

    def __init__(self) -> None:
        self.exact: set[str] = set()
        self.regexes: list[re.Pattern[str]] = []
        self.path_globs: list[str] = []

    def load_file(self, path: str) -> None:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("path:"):
                    glob = line[5:].strip().replace("\\", "/")
                    if glob:
                        self.path_globs.append(glob)
                elif line.startswith("re:"):
                    pat = line[3:].strip()
                    if pat:
                        self.regexes.append(re.compile(pat))
                else:
                    self.exact.add(line)

    @classmethod
    def from_cli(cls, ignore_files: list[str]) -> "IgnoreRules":
        rules = cls()
        default_file = ".hashhoundignore"
        if os.path.isfile(default_file):
            rules.load_file(default_file)
        for fpath in ignore_files:
            rules.load_file(fpath)
        return rules

    def is_ignored_path(self, path: str) -> bool:
        if not self.path_globs:
            return False
        norm = path.replace("\\", "/")
        base = os.path.basename(norm)
        for g in self.path_globs:
            if fnmatch.fnmatch(norm, g) or fnmatch.fnmatch(base, g) or fnmatch.fnmatch(norm, f"*/{g}"):
                return True
        return False

    @staticmethod
    def is_ignored_line(line: str) -> bool:
        return "hashhound:ignore" in line

    def is_ignored_result(self, res: dict) -> bool:
        if not self.exact and not self.regexes:
            return False
        norm = res["normalized"]
        raw = res["input"]
        if norm in self.exact or raw in self.exact:
            return True
        for rx in self.regexes:
            if rx.search(norm) or rx.search(raw):
                return True
        return False
