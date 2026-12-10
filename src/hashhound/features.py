"""Fast single-pass NumPy LUT feature encoder for HashIDNet ONNX inference."""

import numpy as np

HEX_SET = set("0123456789abcdefABCDEF")
CRYPT_SET = set("./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")

# Precomputed ASCII Lookup Tables (0..255)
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
    """Encode a normalized string into (char_ids[160], meta[18]) for ONNX inference."""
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

    is_hex_salted = 0.0
    if n_col == 1:
        p0 = s_strip.split(":", 1)[0]
        if len(p0) in (32, 40, 64, 128) and all(c in HEX_SET for c in p0):
            is_hex_salted = 1.0
    elif n_dol == 1 and not starts_dollar:
        p0 = s_strip.split("$", 1)[0]
        if len(p0) in (32, 40, 64, 128) and all(c in HEX_SET for c in p0):
            is_hex_salted = 1.0

    meta = [
        min(length / 160.0, 2.0), ent / 6.0, n_hex / denom, n_dig / denom, n_low / denom, n_upp / denom,
        min(n_dol / 5.0, 1.0), min(n_col / 16.0, 1.0), min(n_dot / 5.0, 1.0), min(n_eq / 3.0, 1.0),
        min(n_dash / 5.0, 1.0), 1.0 if s_strip.startswith("*") else 0.0,
        is_pure_hex, is_crypt_alpha, starts_dollar, starts_brace, starts_0100, is_hex_salted,
    ]
    return ids, meta
