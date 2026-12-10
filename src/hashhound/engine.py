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
from hashhound.signatures import match_stage1_signature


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

    # Stage 1: fast deterministic signature catalog for unambiguous structured Hashcat formats
    stage1_hits: dict[int, dict] = {}
    nn_indices: list[int] = []
    for i, (work_txt, _) in enumerate(prepped):
        sig = match_stage1_signature(work_txt)
        if sig is not None:
            stage1_hits[i] = sig
        else:
            nn_indices.append(i)

    # Stage 2: batched ONNX neural inference for unstructured / ambiguous strings
    nn_encoded: dict[int, tuple[np.ndarray, list[float]]] = {}
    nn_logits: dict[int, np.ndarray] = {}
    if nn_indices:
        enc_list = [encode_string(prepped[i][0]) for i in nn_indices]
        all_ids = np.stack([e[0] for e in enc_list], axis=0)
        all_meta = np.array([e[1] for e in enc_list], dtype=np.float32)

        raw_logits_chunks = []
        with _INFERENCE_LOCK:
            for s in range(0, len(nn_indices), batch_size):
                out = session.run(None, {"char_ids": all_ids[s:s + batch_size], "meta": all_meta[s:s + batch_size]})[0]
                raw_logits_chunks.append(out)
        raw_logits_all = np.concatenate(raw_logits_chunks, axis=0)
        for pos, orig_i in enumerate(nn_indices):
            nn_encoded[orig_i] = enc_list[pos]
            nn_logits[orig_i] = raw_logits_all[pos]

    results: list[dict] = []
    for i, raw_txt in enumerate(raw_items):
        work_txt, pre_notes = prepped[i]
        if i in stage1_hits:
            sig = stage1_hits[i]
            _, meta_vec = encode_string(work_txt)
            hc_flag = sig["hashcat_mode"]
            results.append({
                "input": raw_txt.strip(),
                "normalized": work_txt,
                "length": len(work_txt),
                "entropy": round(meta_vec[1] * 6.0, 2),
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

        logits, c_notes = apply_hybrid_constraints(nn_logits[i], work_txt)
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
            "entropy": round(nn_encoded[i][1][1] * 6.0, 2),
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
