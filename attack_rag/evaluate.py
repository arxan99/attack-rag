"""Measure how often each retriever finds the right ATT&CK technique for a real procedure description.

Queries: a seeded sample of procedure examples (actor names removed). A hit counts when the labelled
technique is among the top k. "Family" also accepts the parent or a sibling sub-technique
(T1059.001 for T1059.003), the level an analyst often needs first.

    python -m attack_rag.evaluate data/ results/
"""

from __future__ import annotations

import json
import random
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

from .data import FILENAME, load
from .retrieve import BM25Retriever, DenseRetriever, HybridRetriever

SEED = 7
SAMPLE = 3000
KS = (1, 5, 10)


def metrics(ranked_ids: list[list[str]], gold: list[str]) -> dict:
    out = {}
    for k in KS:
        out[f"recall@{k}"] = round(float(np.mean([g in r[:k] for r, g in zip(ranked_ids, gold, strict=True)])), 4)
    out["family_recall@5"] = round(float(np.mean(
        [g.split(".")[0] in {x.split(".")[0] for x in r[:5]} for r, g in zip(ranked_ids, gold, strict=True)])), 4)
    rr = [1.0 / (r.index(g) + 1) if g in r else 0.0 for r, g in zip(ranked_ids, gold, strict=True)]
    out["mrr@10"] = round(float(np.mean(rr)), 4)
    # macro: average recall@5 per technique, so the few very common techniques don't dominate
    per_tech = defaultdict(list)
    for r, g in zip(ranked_ids, gold, strict=True):
        per_tech[g].append(g in r[:5])
    out["macro_recall@5"] = round(float(np.mean([np.mean(v) for v in per_tech.values()])), 4)
    return out


def top_ids(score_matrix: np.ndarray, ids: list[str], k: int = 10) -> list[list[str]]:
    top = np.argsort(-score_matrix, axis=1)[:, :k]
    return [[ids[i] for i in row] for row in top]


def evaluate(data_dir: str | Path, out_dir: str | Path, sample: int = SAMPLE, dense: bool = True) -> dict:
    data_dir, out_dir = Path(data_dir), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    techniques, procedures = load(data_dir / FILENAME)
    rng = random.Random(SEED)
    queries = rng.sample(procedures, min(sample, len(procedures)))
    texts, gold = [q.text for q in queries], [q.technique_id for q in queries]

    bm25 = BM25Retriever(techniques)
    ids = [t.id for t in bm25.techniques]
    bm25_scores = np.vstack([bm25.scores(q) for q in texts])
    result = {"techniques": len(techniques), "procedures": len(procedures), "queries": len(queries),
              "distinct_techniques_in_queries": len(set(gold)),
              "bm25": metrics(top_ids(bm25_scores, ids), gold)}

    if dense:
        dr = DenseRetriever(techniques, cache=data_dir / "embeddings.npz")
        dense_scores = dr.scores_batch(texts)
        hybrid = HybridRetriever(bm25, dr)
        hybrid_scores = np.vstack([hybrid.fuse(b, d) for b, d in zip(bm25_scores, dense_scores, strict=True)])
        result["dense"] = metrics(top_ids(dense_scores, ids), gold)
        result["hybrid"] = metrics(top_ids(hybrid_scores, ids), gold)
        # a few worked examples for the README
        hy = top_ids(hybrid_scores, ids, 3)
        result["examples"] = [{"query": texts[i], "gold": gold[i], "hybrid_top3": hy[i]} for i in range(5)]

    (out_dir / "metrics.json").write_text(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    data = sys.argv[1] if len(sys.argv) > 1 else "data"
    out = sys.argv[2] if len(sys.argv) > 2 else "results"
    print(json.dumps(evaluate(data, out), indent=2))
