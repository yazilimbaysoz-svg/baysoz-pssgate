# baysoz-pssgate

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-pssgate/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-pssgate/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0a7ea4)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Offline Kubernetes Pod Security Standards (PSS) conformance oracle with deterministic CI gates.  
Built by **Baysöz Labs** (`baysozlabs@proton.me`).

`baysoz-pssgate` scans Kubernetes YAML manifests locally (no cluster, no network) and reports violations against the PSS `baseline` and `restricted` profiles. It emits human text, JSON, and SARIF 2.1.0 for GitHub code scanning.

## Why

Pod Security Admission enforces at apply time. Teams need a pre-merge, deterministic answer to: "Does this manifest violate PSS baseline/restricted?" 

`baysoz-pssgate` gives that answer with stable rule IDs, policy suppressions, and CI-friendly exit codes.

## Install

```bash
uv venv
uv pip install -e .
```

For development:

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
```

## Usage

```bash
# Scan a file (baseline profile by default)
baysoz-pssgate scan deploy.yaml

# Enforce restricted profile
baysoz-pssgate scan deploy.yaml --profile restricted

# Emit SARIF for CI/code scanning
baysoz-pssgate scan ./manifests --profile restricted --format sarif --output pss.sarif

# JSON for automation
baysoz-pssgate scan ./manifests --format json

# Apply an explicit policy
baysoz-pssgate scan ./manifests --profile baseline --policy policy.yaml

# Read from stdin
cat pod.yaml | baysoz-pssgate scan - --format text
```

### CLI

```text
baysoz-pssgate --version
baysoz-pssgate 0.1.0 — Baysöz Labs <baysozlabs@proton.me>

baysoz-pssgate --help
usage: baysoz-pssgate [-h] [--version] {scan} ...

baysoz-pssgate — Offline Kubernetes Pod Security Standards conformance oracle. Built by Baysöz Labs <baysozlabs@proton.me>.
```

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | No findings at/above `--fail-on` threshold |
| 2 | Findings at/above threshold (CI gate failure) |
| 1 | Usage/parse/IO/policy error |

## Real CLI output

Command:

```bash
baysoz-pssgate scan examples/bad-pod.yaml --profile restricted --format text --fail-on none
```

Output:

```text
baysoz-pssgate scan report
Source: examples/bad-pod.yaml
Profile: restricted
Objects scanned: 1
Pod specs scanned: 1
Findings: 6
Severity counts: error=5 warning=1 note=0

[ERROR] PSS002 Host namespaces disallowed
  resource: Pod/default/debug
  location: spec.hostNetwork
  message:  Pod sets hostNetwork=true.
[WARNING] PSS006 Host ports disallowed
  resource: Pod/default/debug
  location: spec.containers[app].ports[0].hostPort
  message:  Container 'app' exposes hostPort 8080.
[ERROR] PSS102 Privilege escalation must be disallowed
  resource: Pod/default/debug
  location: spec.containers[app].securityContext.allowPrivilegeEscalation
  message:  Container 'app' must set allowPrivilegeEscalation=false.
[ERROR] PSS103 Running as non-root required
  resource: Pod/default/debug
  location: spec.containers[app].securityContext.runAsNonRoot
  message:  Container 'app' must set runAsNonRoot=true (pod or container level).
[ERROR] PSS105 Seccomp profile required
  resource: Pod/default/debug
  location: spec.containers[app].securityContext.seccompProfile
  message:  Container 'app' must define seccompProfile (RuntimeDefault or Localhost).
[ERROR] PSS106 Capabilities must drop ALL
  resource: Pod/default/debug
  location: spec.containers[app].securityContext.capabilities.drop
  message:  Container 'app' must drop ALL capabilities.
```

## Rule catalog

### Baseline

| ID | Control | Severity |
|---|---|---|
| PSS001 | HostProcess disallowed | error |
| PSS002 | Host namespaces disallowed | error |
| PSS003 | Privileged containers disallowed | error |
| PSS004 | Disallowed capabilities | error |
| PSS005 | hostPath disallowed | error |
| PSS006 | Host ports disallowed | warning |
| PSS007 | AppArmor unconfined disallowed | error |
| PSS008 | SELinux type restricted | error |
| PSS009 | SELinux user/role disallowed | error |
| PSS010 | procMount must be Default | error |
| PSS011 | Seccomp Unconfined disallowed | error |
| PSS012 | Unsafe sysctls disallowed | error |

### Restricted (includes baseline)

| ID | Control | Severity |
|---|---|---|
| PSS101 | Volume types restricted | error |
| PSS102 | allowPrivilegeEscalation=false required | error |
| PSS103 | runAsNonRoot required | error |
| PSS104 | runAsUser 0 disallowed | error |
| PSS105 | Seccomp profile required | error |
| PSS106 | Capabilities must drop ALL | error |
| PSS107 | Only NET_BIND_SERVICE may be added | error |

## Policy suppressions

```yaml
ignore:
  - rule_id: PSS006
    resource_kind: Pod
    resource_name: debug
    reason: "Accepted for local debug pod; tracked in SEC-123"
```

Unknown keys are rejected to prevent silent misconfiguration.

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```mermaid
flowchart LR
  A[YAML manifests] --> B[Loader]
  B --> C[Pod spec extractor]
  C --> D[PSS rule engine]
  D --> E[Policy filter]
  E --> F[Text/JSON/SARIF]
```

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities to `baysozlabs@proton.me`.

## License

MIT © 2026 Baysöz Labs (`baysozlabs@proton.me`).
