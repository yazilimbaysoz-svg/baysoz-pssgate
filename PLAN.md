# Plan — baysoz-pssgate

**Owner:** Baysöz Labs (`baysozlabs@proton.me`)

## Goal

Ship an offline, deterministic Kubernetes Pod Security Standards (PSS) conformance oracle with CI-grade output (text/JSON/SARIF 2.1.0).

## Delivered scope (v0.1.0)

- [x] Market research and architecture docs.
- [x] PSS baseline rule coverage: host namespaces, privileged, capabilities, hostPath, hostPorts, AppArmor/SELinux, procMount, seccomp, sysctls.
- [x] PSS restricted rule coverage: volume types, allowPrivilegeEscalation, runAsNonRoot/runAsUser, seccomp required, drop ALL, NET_BIND_SERVICE only.
- [x] Multi-document YAML and directory scanning.
- [x] Pod spec extraction for Pod, Deployment/DaemonSet/StatefulSet/ReplicaSet/Job, CronJob.
- [x] Policy ignore file with strict schema validation.
- [x] Text/JSON/SARIF 2.1.0 outputs.
- [x] Pytest suite, Ruff, Semgrep CI gates.
- [x] GitHub Actions CI (Python 3.13).

## Quality gates

```bash
uv venv && uv pip install -e . && uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

## Next increments

- Add namespace selector to policy.
- Add JSON/YAML manifest input auto-detection.
- Add fix suggestions / remediation snippets per rule.
- Add optional `--baseline-file` for suppressing known existing violations.
- Expand workload metadata checks (Pod-level annotations for AppArmor on templates).
- Publish package index artifact and signed release.

## Non-goals

- No cluster connection or admission webhook.
- No Helm rendering / kustomize build execution.
- No auto-mutation of manifests.
