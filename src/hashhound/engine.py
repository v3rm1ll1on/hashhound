"""ONNX Runtime inference engine for hashhound."""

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


def _softmax(x: np.ndarray) -> np.ndarray:
    m = np.max(x)
    e = np.exp(x - m)
    return e / np.sum(e)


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


def analyze_batch(
    session: ort.InferenceSession,
    raw_items: list[str],
    batch_size: int = 256,
    top_k: int = 3,
) -> list[dict]:
    if not raw_items:
        return []

    prepped = [preprocess_input(txt) for txt in raw_items]
    encoded = [encode_string(w) for w, _ in prepped]
    all_ids = np.stack([e[0] for e in encoded], axis=0)
    all_meta = np.array([e[1] for e in encoded], dtype=np.float32)

    raw_logits_chunks = []
    with _INFERENCE_LOCK:
        for s in range(0, len(raw_items), batch_size):
            out = session.run(None, {"char_ids": all_ids[s:s + batch_size], "meta": all_meta[s:s + batch_size]})[0]
            raw_logits_chunks.append(out)
    raw_logits_all = np.concatenate(raw_logits_chunks, axis=0)

    results: list[dict] = []
    for i, raw_txt in enumerate(raw_items):
        work_txt, pre_notes = prepped[i]
        logits, c_notes = apply_hybrid_constraints(raw_logits_all[i], work_txt)
        notes = pre_notes + c_notes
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

        best = top_preds[0]
        hc_flag = best_hashcat_flag(best["hashcat"], notes)
        john_fmt = best_john_format(best["class_id"], hc_flag)
        results.append({
            "input": raw_txt.strip(),
            "normalized": work_txt,
            "length": len(work_txt),
            "entropy": round(encoded[i][1][1] * 6.0, 2),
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
