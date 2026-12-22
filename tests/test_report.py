from __future__ import annotations

import json

from baysoz_pssgate.analyzer import load_yaml_documents, scan_documents
from baysoz_pssgate.report import render_json, render_sarif, render_text


def _result():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  hostNetwork: true
  containers:
  - name: app
    image: busybox
    securityContext:
      privileged: true
"""
    docs = load_yaml_documents(y, "t.yaml")
    return scan_documents(docs, "t.yaml", "baseline")


def test_text_contains_branding():
    out = render_text(_result())
    assert "baysoz-pssgate" in out
    assert "PSS002" in out


def test_json_contains_branding():
    data = json.loads(render_json(_result()))
    assert data["tool"]["vendor"] == "Baysöz Labs"
    assert data["tool"]["contact"] == "baysozlabs@proton.me"
    assert data["profile"] == "baseline"


def test_sarif_shape():
    data = json.loads(render_sarif(_result()))
    assert data["$schema"].endswith("sarif-2.1.0.json")
    run = data["runs"][0]
    assert run["tool"]["driver"]["version"]
    assert run["tool"]["driver"]["informationUri"].endswith("baysoz-pssgate")
    uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "t.yaml"
