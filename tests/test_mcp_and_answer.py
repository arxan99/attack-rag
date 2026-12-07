import importlib
import json

import pytest


@pytest.fixture()
def server(data_dir, monkeypatch):
    monkeypatch.setenv("ATTACK_RAG_DATA", str(data_dir))
    monkeypatch.setenv("ATTACK_RAG_RETRIEVER", "bm25")
    import attack_rag.index as index
    importlib.reload(index)
    import attack_rag.mcp_server as srv
    importlib.reload(srv)
    return srv


def _payload(result):
    """Tool output: structured content when the server sends it, else the JSON text blocks."""
    if result.structured_content is not None:
        data = result.structured_content
        return data.get("result", data) if isinstance(data, dict) else data
    blocks = [json.loads(c.text) for c in result.content]
    return blocks[0] if len(blocks) == 1 else blocks


async def test_mcp_tools_over_the_protocol(server):
    from mcp import Client

    async with Client(server.mcp) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
        assert set(tools) == {"search_techniques", "get_technique"}
        assert tools["search_techniques"].annotations.read_only_hint is True
        hits = _payload(await client.call_tool("search_techniques", {"query": "dumped lsass with procdump", "k": 2}))
        assert hits[0]["id"] == "T1003.001" and len(hits) == 2
        tech = _payload(await client.call_tool("get_technique", {"technique_id": "t1486"}))
        assert tech["name"] == "Data Encrypted for Impact"
        bad = await client.call_tool("get_technique", {"technique_id": "rm -rf /"})
        assert bad.is_error


def test_mcp_input_validation(server):
    with pytest.raises(ValueError):
        server.search_techniques("")
    with pytest.raises(ValueError):
        server.search_techniques("x" * 3000)
    with pytest.raises(ValueError):
        server.get_technique("rm -rf /")
    assert all("credential-access" in h["tactics"] for h in server.search_techniques("password", tactic="credential-access"))


def test_answer_without_a_provider_returns_the_prompt(server, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    import attack_rag.answer as answer
    importlib.reload(answer)
    r = answer.answer("procdump against lsass", k=2)
    assert r["provider"] == "none" and "answer" not in r
    assert "<context>" in r["prompt"] and "T1003.001" in r["prompt"]


def test_answer_uses_the_chosen_provider(server, monkeypatch):
    import attack_rag.answer as answer
    importlib.reload(answer)
    monkeypatch.setitem(answer.PROVIDERS, "anthropic", lambda prompt, model: f"model={model}")
    assert answer.answer("ransom note", k=2, provider="anthropic", model="test-model")["answer"] == "model=test-model"
