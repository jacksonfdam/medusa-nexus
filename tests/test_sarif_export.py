"""SARIF 2.1.0 — lossless occurrences, display-only false positives, mitigation in every message."""

from __future__ import annotations

import json
from pathlib import Path

from mnexus.exporters.sarif import to_sarif
from mnexus.intelligence.assessments import submit
from mnexus.models.finding import Severity

from .assessment_helpers import make_finding, make_project, proposal, sub
from .test_assessments_api import _body
from .test_assessments_api import env as env  # noqa: F401 - pytest fixture


def _run(doc: dict) -> dict:
    return doc["runs"][0]


def test_document_shape(tmp_path: Path) -> None:
    doc = to_sarif(make_project(tmp_path, [make_finding()]))
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-schema-2.1.0.json")
    assert len(doc["runs"]) == 1
    driver = _run(doc)["tool"]["driver"]
    assert driver["name"] == "MedusaNexus"
    assert driver["version"]
    assert len(driver["rules"]) == 1
    assert len(_run(doc)["results"]) == 1


def test_every_result_points_at_a_real_rule(tmp_path: Path) -> None:
    fs = [make_finding("FND-1"), make_finding("FND-2", title="Other", cwe="CWE-9")]
    run = _run(to_sarif(make_project(tmp_path, fs)))
    rules = run["tool"]["driver"]["rules"]
    for r in run["results"]:
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"]


def test_one_result_per_occurrence_one_rule_per_group(tmp_path: Path) -> None:
    fs = [make_finding(f"FND-{i}", title=f"Anti-Frida tripwire in lib{i}.so", location=f"lib/lib{i}.so") for i in range(3)]
    run = _run(to_sarif(make_project(tmp_path, fs)))
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 3
    assert {r["properties"]["occurrences"] for r in run["results"]} == {3}
    assert len({r["properties"]["groupId"] for r in run["results"]}) == 1


def test_level_mapping(tmp_path: Path) -> None:
    fs = [make_finding(f"FND-{s.value}", sev=s, title=s.value, cwe=None) for s in Severity]
    levels = {r["properties"]["severity"]: r["level"] for r in _run(to_sarif(make_project(tmp_path, fs)))["results"]}
    assert levels == {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def test_locations(tmp_path: Path) -> None:
    fs = [make_finding("FND-1", location="a/B.java:10", title="t1"),
          make_finding("FND-2", location="res/xml/c.xml", title="t2", cwe=None),
          make_finding("FND-3", location=None, title="t3", cwe=None)]
    by_id = {r["properties"]["findingId"]: r for r in _run(to_sarif(make_project(tmp_path, fs)))["results"]}
    loc1 = by_id["FND-1"]["locations"][0]["physicalLocation"]
    assert loc1["artifactLocation"]["uri"] == "a/B.java"
    assert loc1["region"]["startLine"] == 10
    loc2 = by_id["FND-2"]["locations"][0]["physicalLocation"]
    assert loc2["artifactLocation"]["uri"] == "res/xml/c.xml"
    assert "region" not in loc2
    assert "locations" not in by_id["FND-3"]


def test_message_always_carries_a_mitigation(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(mitigation="rotate and move to the Keystore"))
    text = _run(to_sarif(p))["results"][0]["message"]["text"]
    assert "Mitigation: move to keystore" in text
    assert "Agent mitigation (agent-a): rotate and move to the Keystore" in text


def test_missing_remediation_says_so_instead_of_inventing_one(tmp_path: Path) -> None:
    f = make_finding(sev=Severity.LOW)
    f.remediation = None
    text = _run(to_sarif(make_project(tmp_path, [f])))["results"][0]["message"]["text"]
    assert "no remediation recorded" in text.lower()


def test_false_positive_is_a_normal_result_without_suppressions(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(verdict="false-positive"))
    doc = to_sarif(p)
    (res,) = _run(doc)["results"]
    assert res["properties"]["agentAssessments"][0]["verdict"] == "false-positive"
    assert res["level"] == "error"
    assert "suppressions" not in json.dumps(doc)


def test_agent_finding_is_marked_agent_proposed(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub("new", new_finding=proposal()))
    results = _run(to_sarif(p))["results"]
    assert len(results) == 2
    by_prov = {r["properties"]["provenance"]: r for r in results}
    assert set(by_prov) == {"tool", "agent-proposed"}
    assert by_prov["agent-proposed"]["ruleId"].startswith("agent/")


def test_fingerprints_are_stable_and_distinct_per_location(tmp_path: Path) -> None:
    fs = [make_finding("FND-1", location="a.java:1"), make_finding("FND-2", location="b.java:2")]
    p = make_project(tmp_path, fs)
    a = [r["partialFingerprints"]["mnexus/v1"] for r in _run(to_sarif(p))["results"]]
    b = [r["partialFingerprints"]["mnexus/v1"] for r in _run(to_sarif(p))["results"]]
    assert a == b
    assert len(set(a)) == 2


def test_hostile_text_round_trips_through_json(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(evidence="x", mitigation='"quoted" \\ back\nslash <script>'))
    doc = json.loads(json.dumps(to_sarif(p)))
    assert "<script>" in doc["runs"][0]["results"][0]["message"]["text"]


def test_empty_project_is_a_valid_document(tmp_path: Path) -> None:
    run = _run(to_sarif(make_project(tmp_path)))
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []


def test_route_serves_sarif(env) -> None:  # noqa: F811
    c, pid, *_ = env
    c.post(f"/v1/projects/{pid}/assessments", json=_body())
    r = c.get(f"/v1/projects/{pid}/export/sarif")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/sarif+json")
    assert ".sarif" in r.headers["content-disposition"]
    doc = r.json()
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == 1


def test_route_404_for_unknown_project(env) -> None:  # noqa: F811
    c, *_ = env
    assert c.get("/v1/projects/PRJ-NOPE/export/sarif").status_code == 404


def test_agent_proposed_critical_does_not_trip_severity_gates(tmp_path: Path) -> None:
    p = make_project(tmp_path)
    submit(p, sub("new", new_finding=proposal(severity="critical", remediation="patch it")))
    doc = to_sarif(p)
    (res,) = _run(doc)["results"]
    assert res["level"] == "note"
    assert res["properties"]["severity"] == "critical"  # the agent's claim stays visible
    (rule,) = _run(doc)["tool"]["driver"]["rules"]
    assert "security-severity" not in rule["properties"]
    assert rule["defaultConfiguration"]["level"] == "note"


def test_occurrences_sharing_group_and_location_keep_distinct_fingerprints(tmp_path: Path) -> None:
    fs = [make_finding(f"FND-{i}", title="MD5 hashing referenced", location="classes.dex") for i in range(3)]
    fps = [r["partialFingerprints"]["mnexus/v1"] for r in _run(to_sarif(make_project(tmp_path, fs)))["results"]]
    assert len(set(fps)) == 3
    again = [r["partialFingerprints"]["mnexus/v1"] for r in _run(to_sarif(make_project(tmp_path, fs)))["results"]]
    assert fps == again


def test_message_says_what_the_agent_concluded(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(verdict="false-positive", author="a"))
    submit(p, sub(verdict="confirmed-by-source", author="b"))
    text = _run(to_sarif(p))["results"][0]["message"]["text"]
    assert "Agent verdict (a): false-positive" in text
    assert "not suppressed" in text
    assert "Agent verdict (b): confirmed-by-source" in text
    assert "DISPUTED" in text
