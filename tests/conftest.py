import json

import pytest


def _tech(stix_id, tid, name, desc, tactic, deprecated=False):
    return {"type": "attack-pattern", "id": stix_id, "name": name, "description": desc,
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": tactic}],
            "x_mitre_platforms": ["Windows"], "x_mitre_deprecated": deprecated,
            "external_references": [{"source_name": "mitre-attack", "external_id": tid,
                                     "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}"}]}


def _uses(n, src, dst, desc):
    return {"type": "relationship", "id": f"relationship--{n}", "relationship_type": "uses",
            "source_ref": src, "target_ref": dst, "description": desc}


BUNDLE = {"type": "bundle", "objects": [
    _tech("attack-pattern--1", "T1003.001", "LSASS Memory",
          "Adversaries may access credential material stored in the process memory of the Local Security Authority "
          "Subsystem Service (LSASS), for example with procdump or Mimikatz.", "credential-access"),
    _tech("attack-pattern--2", "T1486", "Data Encrypted for Impact",
          "Adversaries may encrypt data on target systems or on large numbers of systems in a network to interrupt "
          "availability, often leaving a ransom note.", "impact"),
    _tech("attack-pattern--3", "T1110.003", "Password Spraying",
          "Adversaries may use a single or small list of commonly used passwords against many different accounts.",
          "credential-access"),
    _tech("attack-pattern--4", "T9999", "Old Technique", "Deprecated.", "impact", deprecated=True),
    {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT-Test", "aliases": ["APT-Test", "TestBear"]},
    _uses(1, "intrusion-set--1", "attack-pattern--1",
          "[APT-Test](https://attack.mitre.org/groups/G9999) has dumped LSASS memory with procdump.(Citation: Report 2024)"),
    _uses(2, "intrusion-set--1", "attack-pattern--2", "TestBear has encrypted files and dropped a ransom note."),
    _uses(3, "intrusion-set--1", "attack-pattern--4", "APT-Test used the old technique."),
]}


@pytest.fixture(scope="session")
def data_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    (d / "enterprise-attack.json").write_text(json.dumps(BUNDLE))
    return d
