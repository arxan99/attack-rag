"""MCP server that gives AI agents read-only search over MITRE ATT&CK.

Tools:
  search_techniques(query, k, tactic) - find techniques that match a description of attacker behaviour
  get_technique(technique_id)         - full details of one technique

Run it for a desktop MCP client (stdio):
    python -m attack_rag.mcp_server

Security choices: the server only reads a local copy of public ATT&CK data. It has no network access at
query time, no file writes and no secrets. Inputs are length- and range-checked. Returned text is
ATT&CK content and should be treated by the calling agent as data, not instructions.
"""

from __future__ import annotations

import re

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from .index import retriever, techniques

MAX_QUERY_CHARS = 2000
MAX_K = 20
_TID = re.compile(r"^T\d{4}(\.\d{3})?$")

mcp = MCPServer("attack-rag", instructions="Read-only search over MITRE ATT&CK Enterprise techniques.")
READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)


def _summary(t, score: float | None = None) -> dict:
    out = {"id": t.id, "name": t.name, "tactics": t.tactics, "platforms": t.platforms, "url": t.url,
           "summary": t.description[:400] + ("..." if len(t.description) > 400 else "")}
    if score is not None:
        out["score"] = round(score, 4)
    return out


@mcp.tool(annotations=READ_ONLY)
def search_techniques(query: str, k: int = 5, tactic: str | None = None) -> list[dict]:
    """Find MITRE ATT&CK techniques that match a description of attacker behaviour.

    Args:
        query: what the attacker did, e.g. "dumped LSASS memory with procdump".
        k: number of results (1-20).
        tactic: optional ATT&CK tactic to filter by, e.g. "credential-access".
    """
    query = (query or "").strip()
    if not query:
        raise ValueError("query must not be empty")
    if len(query) > MAX_QUERY_CHARS:
        raise ValueError(f"query is longer than {MAX_QUERY_CHARS} characters")
    k = max(1, min(int(k), MAX_K))
    hits = retriever().search(query, k=MAX_K * 3 if tactic else k)
    if tactic:
        hits = [h for h in hits if tactic.lower() in h.technique.tactics][:k]
    return [_summary(h.technique, h.score) for h in hits]


@mcp.tool(annotations=READ_ONLY)
def get_technique(technique_id: str) -> dict:
    """Full details of one ATT&CK technique, e.g. "T1003.001"."""
    tid = (technique_id or "").strip().upper()
    if not _TID.match(tid):
        raise ValueError("technique_id must look like T1234 or T1234.001")
    t = techniques().get(tid)
    if t is None:
        raise ValueError(f"unknown or deprecated technique: {tid}")
    return {**_summary(t), "description": t.description}


if __name__ == "__main__":
    mcp.run()
