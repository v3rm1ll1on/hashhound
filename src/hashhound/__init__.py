"""hashhound: Hybrid neural + forensics hash, KDF, and secret identifier."""

from functools import lru_cache
from hashhound.engine import analyze_batch, load_onnx_session

__version__ = "1.3.0"
__all__ = ["__version__", "identify", "identify_batch"]


@lru_cache(maxsize=1)
def _get_session():
    return load_onnx_session()


def identify(text: str, top_k: int = 3) -> dict:
    """Identify a single hash, KDF, auth ticket, or secret string."""
    return analyze_batch(_get_session(), [text], top_k=top_k)[0]


def identify_batch(items: list[str], batch_size: int = 256, top_k: int = 3) -> list[dict]:
    """Identify a batch of strings using batched ONNX inference."""
    return analyze_batch(_get_session(), items, batch_size=batch_size, top_k=top_k)
