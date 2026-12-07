"""Retrievers over ATT&CK techniques: BM25 (keywords), dense embeddings (meaning) and a hybrid of both."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from rank_bm25 import BM25Okapi

from .data import Technique

DENSE_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
_TOKEN = re.compile(r"[a-z0-9][a-z0-9_.\-]*")
_STOP = set("a an the and or of to in on for with by from as is are was were be been it its this that these those "
            "can may has have had use used using via into which who also such other their they them than then".split())


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP]


@dataclass
class Hit:
    technique: Technique
    score: float


class Retriever:
    name = "base"

    def __init__(self, techniques: dict[str, Technique]):
        self.techniques = list(techniques.values())

    def scores(self, query: str) -> np.ndarray:
        raise NotImplementedError

    def search(self, query: str, k: int = 5) -> list[Hit]:
        s = self.scores(query)
        top = np.argsort(-s)[:k]
        return [Hit(self.techniques[i], float(s[i])) for i in top]


class BM25Retriever(Retriever):
    name = "bm25"

    def __init__(self, techniques: dict[str, Technique]):
        super().__init__(techniques)
        self.bm25 = BM25Okapi([tokenize(t.text) for t in self.techniques])

    def scores(self, query: str) -> np.ndarray:
        return np.asarray(self.bm25.get_scores(tokenize(query)))


class DenseRetriever(Retriever):
    """Sentence embeddings + cosine similarity. Needs the optional `dense` extra (sentence-transformers)."""
    name = "dense"

    def __init__(self, techniques: dict[str, Technique], cache: str | Path | None = None, model: str = DENSE_MODEL):
        super().__init__(techniques)
        from sentence_transformers import SentenceTransformer
        self.model = SentenceTransformer(model)
        cache = Path(cache) if cache else None
        ids = [t.id for t in self.techniques]
        if cache and cache.exists():
            saved = np.load(cache, allow_pickle=False)
            if list(saved["ids"]) == ids:
                self.emb = saved["emb"]
                return
        self.emb = self.encode([t.text for t in self.techniques])
        if cache:
            cache.parent.mkdir(parents=True, exist_ok=True)
            np.savez(cache, ids=np.array(ids), emb=self.emb)

    def encode(self, texts: list[str]) -> np.ndarray:
        return self.model.encode(texts, batch_size=64, normalize_embeddings=True, show_progress_bar=False)

    def scores(self, query: str) -> np.ndarray:
        return self.emb @ self.encode([query])[0]

    def scores_batch(self, queries: list[str]) -> np.ndarray:
        return self.encode(queries) @ self.emb.T


class HybridRetriever(Retriever):
    """Reciprocal rank fusion of BM25 and dense rankings: each list contributes 1 / (k + rank)."""
    name = "hybrid"

    def __init__(self, bm25: BM25Retriever, dense: DenseRetriever, k: int = 60):
        self.techniques, self.bm25, self.dense, self.k = bm25.techniques, bm25, dense, k

    def fuse(self, bm25_scores: np.ndarray, dense_scores: np.ndarray) -> np.ndarray:
        out = np.zeros(len(self.techniques))
        for s in (bm25_scores, dense_scores):
            ranks = np.empty(len(s), dtype=int)
            ranks[np.argsort(-s)] = np.arange(1, len(s) + 1)
            out += 1.0 / (self.k + ranks)
        return out

    def scores(self, query: str) -> np.ndarray:
        return self.fuse(self.bm25.scores(query), self.dense.scores(query))
