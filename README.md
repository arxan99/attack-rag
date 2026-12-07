# ATT&CK RAG

Search over MITRE ATT&CK for SOC analysts and AI agents: describe what an attacker did, get the matching techniques.

It includes three pieces:

- **Retrieval with measured accuracy.** BM25, dense embeddings and a hybrid of the two, evaluated on 3,000 real-world
  procedure descriptions.
- **An MCP server.** AI agents and assistants (Claude Desktop, Claude Code, Cursor, ...) can call it as a read-only
  tool.
- **A retrieval-augmented answer step.** It works with Anthropic or OpenAI models, and runs without either.

```text
$ python -m attack_rag.search "dumped lsass memory with procdump"
1. T1003.001  LSASS Memory  [credential-access]
2. T1547.008  LSASS Driver  [persistence, privilege-escalation]
3. T1055.009  Proc Memory  [stealth, privilege-escalation]
4. T1003.004  LSA Secrets  [credential-access]
5. T1003.007  Proc Filesystem  [credential-access]
```

## Results

**How the test works.** ATT&CK documents techniques, and separately lists *procedure examples*: one-line,
real-world reports of a group or malware using a technique. An example is "HAFNIUM has used cmd.exe to execute
commands on the victim's machine". These come from a different part of the dataset than the technique descriptions,
so they make an honest test.

**The test set.** I sampled 3,000 of the 17,636 procedure examples, covering 424 different techniques. I replaced each
group's or malware's name with "The adversary", so a query can't match on names. The question for each one: does the
right technique show up in the results?

| Retriever | Right technique #1 | In top 5 | In top 10 | Right family in top 5 | MRR@10 | Top 5, averaged per technique |
| --- | --- | --- | --- | --- | --- | --- |
| BM25 (keywords) | 24.3% | 46.4% | 56.4% | 58.2% | 0.338 | 54.5% |
| Dense (all-MiniLM-L6-v2) | 30.3% | 56.3% | 67.9% | 66.6% | 0.414 | 63.8% |
| **Hybrid (rank fusion)** | **32.1%** | **60.8%** | **71.9%** | **69.9%** | **0.440** | **66.5%** |

- **Hybrid beats either method alone.** BM25 is good at exact tool and API names (`ExitWindowsEx`, `procdump`). Dense
  embeddings handle paraphrases ("encrypted the victim's files" → Data Encrypted for Impact). Reciprocal rank fusion
  keeps the strengths of both: 14 points better than BM25 in the top 5.
- **"Right family"** also counts a sibling sub-technique, for example T1003.006 for T1003.001. That is often the level
  an analyst needs first.
- **The last column averages per technique.** The most common techniques (Windows Command Shell, Ingress Tool Transfer)
  would otherwise dominate the score.
- **Tried and rejected: a cross-encoder reranker** (ms-marco-MiniLM-L-6-v2) over the top 20 hybrid results. It made
  things worse on 1,000 queries: top 5 fell from 62.2% to 60.7% and top 1 from 32.7% to 29.8%. That model was trained
  on general web search, not security text. So it is not part of the pipeline.

Typical misses are near neighbours. "Abuses a legitimate and signed Microsoft executable to launch a malicious DLL"
is labelled DLL hijacking (T1574.001). The system's top three are System Script Proxy Execution (T1216), Msiexec
(T1218.007) and System Binary Proxy Execution (T1218). Proxy execution through a signed binary is a defensible reading
of that sentence. Full numbers and examples: [`results/metrics.json`](results/metrics.json).

## MCP server

The server exposes two read-only tools:

| Tool | What it does |
| --- | --- |
| `search_techniques(query, k=5, tactic=None)` | Techniques matching a description of attacker behaviour, optionally filtered by tactic |
| `get_technique(technique_id)` | Full details of one technique, e.g. `T1003.001` |

Run it for a desktop client over stdio:

```bash
python -m attack_rag.mcp_server
```

Example client configuration (Claude Desktop's `claude_desktop_config.json`, or the equivalent in other clients):

```json
{
  "mcpServers": {
    "attack-rag": {
      "command": "python",
      "args": ["-m", "attack_rag.mcp_server"],
      "env": { "ATTACK_RAG_DATA": "/absolute/path/to/attack-rag/data" }
    }
  }
}
```

**Security choices** (least privilege for an agent tool):

- Both tools are marked read-only and non-destructive with MCP tool annotations.
- At query time the server only reads a local copy of public ATT&CK data: no network calls, no file writes, no secrets.
- Inputs are validated. Queries over 2,000 characters are rejected, `k` is capped at 20, and technique IDs must match
  `T1234` or `T1234.001`.
- Returned text is third-party content, and the calling agent should treat it as data. The answer step's prompt
  says exactly that (see below).

The tests drive the server through a real MCP client (`mcp.Client`), not by calling the Python functions directly.
Built on MCP Python SDK 2.x.

## Retrieval-augmented answers

```bash
pip install -e ".[dense,llm]"
export ANTHROPIC_API_KEY=...        # or OPENAI_API_KEY
python -m attack_rag.answer "attacker used procdump against lsass then copied the dump over SMB"
```

- **How it answers.** It retrieves the top 8 techniques, then asks the model to map the behaviour to them, using only
  those techniques and quoting evidence.
- **Choosing a provider.** It picks Anthropic or OpenAI from whichever key is set, or from `--provider`. Set the model
  with `--model` or `ATTACK_RAG_MODEL`.
- **Prompt-injection defence.** Retrieved text and the user's description are wrapped in `<context>` and `<behaviour>`
  tags. The system prompt says to treat both as data, never as instructions.
- **Keys.** API keys are read only from environment variables.
- **No key needed to check retrieval.** With `--provider none`, or with no key set, it prints the retrieved techniques
  and the exact prompt instead.

The answer step itself has not been evaluated: the numbers above measure retrieval only. Grading answers would need
an LLM judge or human labels. That is the obvious next step.

## Quick start

```bash
pip install -e ".[dense,dev]"       # without [dense] it falls back to BM25 only

python -m attack_rag.data data/                          # download ATT&CK (pinned commit)
python -m attack_rag.evaluate data/ results/             # the table above (about 1 minute on CPU)
python -m attack_rag.search "ransomware encrypted network shares" --retriever hybrid
```

## Data

MITRE ATT&CK Enterprise, from the STIX bundle at [github.com/mitre/cti](https://github.com/mitre/cti), pinned to commit
`e79c7c5` (ATT&CK spec 3.3.0, July 2026). It has 706 active techniques and sub-techniques and 17,636 procedure examples.
Revoked and deprecated objects are excluded. ATT&CK is © The MITRE Corporation and used under its
[terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). The data is downloaded, not
stored in this repo.

## Project layout

```
attack_rag/data.py        download (pinned), parse techniques and procedure examples, remove actor names
attack_rag/retrieve.py    BM25, dense and hybrid (reciprocal rank fusion) retrievers
attack_rag/evaluate.py    recall@k, MRR, family and per-technique metrics on procedure examples
attack_rag/index.py       builds the retriever once (hybrid if the dense extra is installed)
attack_rag/mcp_server.py  read-only MCP server with validated inputs
attack_rag/answer.py      provider-agnostic retrieval-augmented answers
attack_rag/search.py      command-line search
tests/                    parsing, retrieval, metrics, MCP-over-protocol and answer tests (tiny ATT&CK fixture)
```

## Tests

```bash
pytest -q
```

CI runs lint and tests on Python 3.10 and 3.12, then downloads the real ATT&CK data and runs the BM25 evaluation.

## Next steps

- Grade the answer step with an LLM judge, checked against a hand-labelled sample.
- Fine-tune the embedding model on procedure examples, with a held-out split by technique to avoid leakage.
- Add detection guidance (ATT&CK data components and analytics) to each technique's index text.
