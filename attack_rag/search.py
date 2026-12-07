"""Search ATT&CK from the command line.

    python -m attack_rag.search "dumped lsass memory with procdump" --k 5 --retriever hybrid
"""

from __future__ import annotations

import argparse

from .index import retriever


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("query")
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--retriever", choices=["auto", "bm25", "dense", "hybrid"], default=None)
    a = ap.parse_args(argv)
    for rank, h in enumerate(retriever(a.retriever).search(a.query, a.k), 1):
        t = h.technique
        print(f"{rank}. {t.id:<10} {t.name}  [{', '.join(t.tactics)}]")


if __name__ == "__main__":
    main()
