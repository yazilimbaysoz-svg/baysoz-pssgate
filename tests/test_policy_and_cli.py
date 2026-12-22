from __future__ import annotations

import json
from pathlib import Path

from baysoz_pssgate.cli import main
from baysoz_pssgate.policy import apply_policy, load_policy
from baysoz_pssgate.analyzer import Finding


def test_policy_ignore_by_rule(tmp_path: Path):
    p = tmp_path / "policy.yaml"
    p.write_text("ignore:\n  - rule_id: PSS002\n    reason: trusted host\n", encoding="utf-8")
    rules = load_policy(p.read_text(), str(p))
    findings = [
        Finding("PSS002", "error", "baseline", "Pod/a", "spec.hostNetwork", "x", "t", "a.yaml"),
        Finding("PSS003", "error", "baseline", "Pod/a", "spec.c", "y", "t2", "a.yaml"),
    ]
    kept, suppressed = apply_policy(findings, rules)
    assert [f.rule_id for f in kept] == ["PSS003"]
    assert [f.rule_id for f in suppressed] == ["PSS002"]


def test_policy_invalid_rejects_unknown_key(tmp_path: Path):
    p = tmp_path / "policy.yaml"
    p.write_text("ignore:\n  - rule_id: PSS002\n    nope: x\n", encoding="utf-8")
    try:
        load_policy(p.read_text(), str(p))
    except ValueError as e:
        assert "unknown keys" in str(e)
    else:
        raise AssertionError("expected ValueError")


def test_cli_scan_json(tmp_path: Path, capsys):
    m = tmp_path / "pod.yaml"
    m.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: bad}\nspec:\n"
        "  hostPID: true\n"
        "  containers:\n  - name: c\n    image: busybox\n",
        encoding="utf-8",
    )
    rc = main(["scan", str(m), "--format", "json", "--fail-on", "none"])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["tool"]["vendor"] == "Baysöz Labs"
    assert data["tool"]["contact"] == "baysozlabs@proton.me"
    assert data["summary"]["error"] >= 1


def test_cli_scan_sarif(tmp_path: Path, capsys):
    m = tmp_path / "pod.yaml"
    m.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: bad}\nspec:\n"
        "  hostIPC: true\n"
        "  containers:\n  - name: c\n    image: busybox\n",
        encoding="utf-8",
    )
    rc = main(["scan", str(m), "--format", "sarif", "--fail-on", "none"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-pssgate"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert len(run["results"]) >= 1


def test_cli_exit_codes(tmp_path: Path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: bad}\nspec:\n"
        "  hostNetwork: true\n"
        "  containers:\n  - name: c\n    image: busybox\n",
        encoding="utf-8",
    )
    rc = main(["scan", str(bad), "--fail-on", "error"])
    _ = capsys.readouterr()
    assert rc == 2

    ok = tmp_path / "ok.yaml"
    ok.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: ok}\nspec:\n"
        "  containers:\n  - name: c\n    image: busybox\n",
        encoding="utf-8",
    )
    rc2 = main(["scan", str(ok), "--fail-on", "error"])
    _ = capsys.readouterr()
    assert rc2 == 0


def test_cli_directory_scan(tmp_path: Path, capsys):
    d = tmp_path / "manifests"
    d.mkdir()
    (d / "a.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n"
        "  containers:\n  - {name: c, image: busybox}\n",
        encoding="utf-8",
    )
    (d / "b.yml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: b}\nspec:\n"
        "  hostPID: true\n"
        "  containers:\n  - {name: c, image: busybox}\n",
        encoding="utf-8",
    )
    rc = main(["scan", str(d), "--format", "json", "--fail-on", "none"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["pods_scanned"] == 2
    assert any(f["resource"] == "Pod/b" for f in data["findings"])
