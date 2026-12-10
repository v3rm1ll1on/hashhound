"""ONNX Runtime inference engine for hashhound."""

from functools import lru_cache
import os
import sys
import threading
import numpy as np
import onnxruntime as ort

_INFERENCE_LOCK = threading.Lock()

from hashhound.classes import HASH_CLASSES
from hashhound.features import encode_string
from hashhound.forensics import (
    apply_hybrid_constraints,
    best_hashcat_flag,
    best_john_format,
    build_hashcat_cmd,
    preprocess_input,
)
from hashhound.signatures import match_stage1_signature


def _softmax(x: np.ndarray) -> np.ndarray:
    m = np.max(x)
    e = np.exp(x - m)
    return e / np.sum(e)


@lru_cache(maxsize=1)
def load_onnx_session() -> ort.InferenceSession:
    onnx_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hashhound.onnx")
    if not os.path.exists(onnx_path):
        print(f"Error: {onnx_path} not found!", file=sys.stderr)
        sys.exit(1)
    opts = ort.SessionOptions()
    opts.log_severity_level = 3
    opts.intra_op_num_threads = min(os.cpu_count() or 4, 8)
    opts.inter_op_num_threads = 1
    return ort.InferenceSession(onnx_path, sess_options=opts, providers=["CPUExecutionProvider"])


def _fast_entropy(s: str) -> float:
    raw = s.encode("utf-8", errors="replace")
    if not raw:
        return 0.0
    arr = np.frombuffer(raw, dtype=np.uint8)
    bc = np.bincount(arr)
    nz = bc[bc > 0] / arr.size
    return round(float(-np.sum(nz * np.log2(nz))), 2)


def analyze_batch(
    session: ort.InferenceSession | None,
    raw_items: list[str],
    batch_size: int = 256,
    top_k: int = 3,
) -> list[dict]:
    if not raw_items:
        return []

    prepped = [preprocess_input(txt) for txt in raw_items]

    # Deduplicate work_txt before Stage-1 and Stage-2 ONNX inference
    unique_works: list[str] = []
    work_to_uid: dict[str, int] = {}
    for work_txt, _ in prepped:
        if work_txt not in work_to_uid:
            work_to_uid[work_txt] = len(unique_works)
            unique_works.append(work_txt)

    # Stage 1: fast deterministic signature catalog for unambiguous structured formats
    stage1_hits: dict[int, dict] = {}
    nn_uids: list[int] = []
    for uid, work_txt in enumerate(unique_works):
        sig = match_stage1_signature(work_txt)
        if sig is not None:
            stage1_hits[uid] = sig
        else:
            nn_uids.append(uid)

    # Stage 2: batched ONNX neural inference ONLY for unique unstructured/ambiguous strings
    nn_cache: dict[int, tuple[float, list[dict], list[str]]] = {}
    if nn_uids:
        if session is None:
            session = load_onnx_session()
        enc_list = [encode_string(unique_works[uid]) for uid in nn_uids]
        all_ids = np.stack([e[0] for e in enc_list], axis=0)
        all_meta = np.array([e[1] for e in enc_list], dtype=np.float32)

        raw_logits_chunks = []
        with _INFERENCE_LOCK:
            for s in range(0, len(nn_uids), batch_size):
                out = session.run(None, {"char_ids": all_ids[s:s + batch_size], "meta": all_meta[s:s + batch_size]})[0]
                raw_logits_chunks.append(out)
        raw_logits_all = np.concatenate(raw_logits_chunks, axis=0)

        for pos, uid in enumerate(nn_uids):
            work_txt = unique_works[uid]
            logits, c_notes = apply_hybrid_constraints(raw_logits_all[pos], work_txt)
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
            nn_cache[uid] = (round(enc_list[pos][1][1] * 6.0, 2), top_preds, c_notes)

    stage1_ent: dict[int, float] = {}
    results: list[dict] = []
    for i, raw_txt in enumerate(raw_items):
        work_txt, pre_notes = prepped[i]
        uid = work_to_uid[work_txt]
        if uid in stage1_hits:
            sig = stage1_hits[uid]
            if uid not in stage1_ent:
                stage1_ent[uid] = _fast_entropy(work_txt)
            hc_flag = sig["hashcat_mode"]
            results.append({
                "input": raw_txt.strip(),
                "normalized": work_txt,
                "length": len(work_txt),
                "entropy": stage1_ent[uid],
                "type": sig["type"],
                "class_id": sig["class_id"],
                "confidence": 1.0,
                "hashcat_mode": hc_flag,
                "hashcat_cmd": build_hashcat_cmd(hc_flag, sig["class_id"], work_txt, pre_notes),
                "hashcat_all": sig["hashcat_all"],
                "john_format": sig["john_format"],
                "low_confidence": False,
                "notes": pre_notes,
                "top_k": [{
                    "class_id": sig["class_id"],
                    "type": sig["type"],
                    "confidence": 1.0,
                    "hashcat": sig["hashcat_all"],
                    "description": sig["description"],
                }],
            })
            continue

        ent, top_preds, c_notes = nn_cache[uid]
        notes = pre_notes + c_notes
        best = top_preds[0]
        hc_flag = best_hashcat_flag(best["hashcat"], notes)
        john_fmt = best_john_format(best["class_id"], hc_flag)
        results.append({
            "input": raw_txt.strip(),
            "normalized": work_txt,
            "length": len(work_txt),
            "entropy": ent,
            "type": best["type"],
            "class_id": best["class_id"],
            "confidence": best["confidence"],
            "hashcat_mode": hc_flag,
            "hashcat_cmd": build_hashcat_cmd(hc_flag, best["class_id"], work_txt, notes),
            "hashcat_all": best["hashcat"],
            "john_format": john_fmt,
            "low_confidence": best["confidence"] < 0.65,
            "notes": notes,
            "top_k": top_preds,
        })
    return results
