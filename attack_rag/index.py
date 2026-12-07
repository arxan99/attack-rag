"""Builds the retriever once, choosing hybrid when the dense extra is installed and BM25 otherwise."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from .data import FILENAME, Technique, download, load
from .retrieve import BM25Retriever, HybridRetriever, Retriever

DATA_DIR = Path(os.environ.get("ATTACK_RAG_DATA", "data"))
DEFAULT_KIND = os.environ.get("ATTACK_RAG_RETRIEVER", "auto")   # auto | bm25 | dense | hybrid


@lru_cache(maxsize=1)
def techniques() -> dict[str, Technique]:
    path = DATA_DIR / FILENAME
    if not path.exists():
        download(DATA_DIR)
    return load(path)[0]


@lru_cache(maxsize=2)
def retriever(kind: str | None = None) -> Retriever:
    kind = kind or DEFAULT_KIND
    tech = techniques()
    bm25 = BM25Retriever(tech)
    if kind == "bm25":
        return bm25
    try:
        from .retrieve import DenseRetriever
        dense = DenseRetriever(tech, cache=DATA_DIR / "embeddings.npz")
    except ImportError:
        if kind in ("dense", "hybrid"):
            raise
        return bm25
    if kind == "dense":
        return dense
    return HybridRetriever(bm25, dense)
