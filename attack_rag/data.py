"""Load MITRE ATT&CK (Enterprise) techniques and procedure examples from the official STIX bundle.

Techniques are the documents we search. Procedure examples (for example "HAFNIUM has used cmd.exe to
execute commands") are real-world descriptions of an adversary using one technique; they are the
labelled evaluation queries. The two come from different parts of the bundle, so the evaluation
never asks the system to find a technique from its own description.

    python -m attack_rag.data data/
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

# Pinned to one commit of github.com/mitre/cti so results are reproducible (ATT&CK spec 3.3.0, July 2026).
CTI_COMMIT = "e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07"
URL = f"https://raw.githubusercontent.com/mitre/cti/{CTI_COMMIT}/enterprise-attack/enterprise-attack.json"
FILENAME = "enterprise-attack.json"

_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")      # [HAFNIUM](https://attack.mitre.org/...) -> HAFNIUM
_CITATION = re.compile(r"\(Citation:[^)]*\)")
_SPACES = re.compile(r"\s+")


@dataclass
class Technique:
    id: str                    # e.g. T1110.003
    name: str
    description: str
    tactics: list[str] = field(default_factory=list)
    platforms: list[str] = field(default_factory=list)
    url: str = ""

    @property
    def parent(self) -> str:
        return self.id.split(".")[0]

    @property
    def text(self) -> str:
        """What gets indexed."""
        return f"{self.name}. {self.description}"


@dataclass
class Procedure:
    technique_id: str
    actor: str                 # group, software or campaign name, removed from the query text
    text: str


def clean(text: str) -> str:
    text = _CITATION.sub("", text or "")
    text = _LINK.sub(r"\1", text)
    return _SPACES.sub(" ", text).strip()


def download(out_dir: str | Path) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    target = out / FILENAME
    if not target.exists():
        with urllib.request.urlopen(URL, timeout=180) as r:
            target.write_bytes(r.read())
    return target


def _active(o: dict) -> bool:
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def _attack_id(o: dict) -> str | None:
    for ref in o.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _attack_url(o: dict) -> str:
    for ref in o.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("url", "")
    return ""


def load(path: str | Path) -> tuple[dict[str, Technique], list[Procedure]]:
    objects = json.loads(Path(path).read_text())["objects"]
    by_stix = {o["id"]: o for o in objects}

    techniques: dict[str, Technique] = {}
    stix_to_tid: dict[str, str] = {}
    for o in objects:
        if o["type"] != "attack-pattern" or not _active(o):
            continue
        tid = _attack_id(o)
        if not tid:
            continue
        stix_to_tid[o["id"]] = tid
        techniques[tid] = Technique(
            id=tid, name=o["name"], description=clean(o.get("description", "")),
            tactics=[p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
            platforms=o.get("x_mitre_platforms", []), url=_attack_url(o))

    procedures = []
    for o in objects:
        if o["type"] != "relationship" or o.get("relationship_type") != "uses" or not _active(o):
            continue
        tid = stix_to_tid.get(o["target_ref"])
        source = by_stix.get(o["source_ref"])
        if not tid or not source or not _active(source) or not o.get("description"):
            continue
        text = clean(o["description"])
        actor = source.get("name", "")
        for name in [actor, *source.get("aliases", []), *source.get("x_mitre_aliases", [])]:
            if name:   # remove the actor's name so the query describes behaviour only
                text = re.sub(re.escape(name), "The adversary", text, flags=re.I)
        if len(text) >= 25:
            procedures.append(Procedure(technique_id=tid, actor=actor, text=text))
    return techniques, procedures


if __name__ == "__main__":
    print(download(sys.argv[1] if len(sys.argv) > 1 else "data"))
