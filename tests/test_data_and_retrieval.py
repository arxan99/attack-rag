from attack_rag.data import clean, load
from attack_rag.evaluate import metrics
from attack_rag.retrieve import BM25Retriever


def test_load_skips_deprecated_and_hides_actor_names(data_dir):
    techniques, procedures = load(data_dir / "enterprise-attack.json")
    assert set(techniques) == {"T1003.001", "T1486", "T1110.003"}
    assert techniques["T1003.001"].parent == "T1003"
    assert len(procedures) == 2                                    # the deprecated technique's example is dropped
    text = " ".join(p.text for p in procedures)
    assert "APT-Test" not in text and "TestBear" not in text and "Citation" not in text


def test_clean_strips_links_and_citations():
    assert clean("[HAFNIUM](https://x) used cmd.(Citation: R1)") == "HAFNIUM used cmd."


def test_bm25_finds_the_right_technique(data_dir):
    techniques, _ = load(data_dir / "enterprise-attack.json")
    r = BM25Retriever(techniques)
    assert r.search("procdump against lsass", k=1)[0].technique.id == "T1003.001"
    assert r.search("files encrypted, ransom note left", k=1)[0].technique.id == "T1486"


def test_metrics():
    m = metrics([["T1", "T2"], ["T3.001", "T4"]], ["T2", "T3.002"])
    assert m["recall@1"] == 0.0 and m["recall@5"] == 0.5 and m["family_recall@5"] == 1.0 and m["mrr@10"] == 0.25
