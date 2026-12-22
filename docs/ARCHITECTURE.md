# Architecture — baysoz-pssgate

**Baysöz Labs** (`baysozlabs@proton.me`)

## Overview

`baysoz-pssgate` is an offline, deterministic Kubernetes Pod Security Standards (PSS) conformance oracle. It parses YAML manifests, extracts Pod specs from workload objects, evaluates them against a stable rule catalog, applies optional policy suppressions, and emits text/JSON/SARIF reports.

```
YAML file/dir/stdin
        |
        v
+-------------------+     +------------------+
| loader (PyYAML)   | --> | document walker  |
+-------------------+     +------------------+
                                   |
                                   v
                         +--------------------+
                         | pod spec extractor |
                         | Pod/Deploy/Job/... |
                         +--------------------+
                                   |
                                   v
                         +--------------------+
                         | rules engine       |
                         | baseline/restricted|
                         +--------------------+
                                   |
                                   v
                         +--------------------+     +---------------+
                         | findings (sorted)  | --> | policy filter |
                         +--------------------+     +---------------+
                                   |
                                   v
                      +------------+------------+-------------+
                      |            |            |             |
                    text         JSON      SARIF 2.1.0     exit code
```

## Modules

- `baysoz_pssgate.cli` — argparse CLI, exit codes, file/dir/stdin handling.
- `baysoz_pssgate.analyzer` — YAML loading, resource/pod-spec extraction, rule evaluation, finding model.
- `baysoz_pssgate.rules` — stable PSS rule catalog and profile constants.
- `baysoz_pssgate.policy` — YAML ignore-policy loader/validator and matcher.
- `baysoz_pssgate.report` — deterministic text/JSON/SARIF 2.1.0 renderers.

## Data model

`Finding`:
- `rule_id` (stable, e.g. `PSS003`)
- `severity` (`error|warning|note`)
- `profile` (`baseline|restricted`)
- `resource` (`Kind/namespace/name` or `Kind/name`)
- `location` (JSON-path-like field location)
- `message`, `title`, `source`

## Rule evaluation

The engine evaluates each Pod spec once per selected profile:

- **Baseline** (PSS001-PSS012): hostProcess, host namespaces, privileged, disallowed capabilities, hostPath, hostPorts, AppArmor unconfined, SELinux type/user/role, procMount, seccomp Unconfined, unsafe sysctls.
- **Restricted** (includes baseline + PSS101-PSS107): allowed volume types, allowPrivilegeEscalation=false, runAsNonRoot required, runAsUser != 0, seccomp required (RuntimeDefault/Localhost), capabilities drop ALL, only NET_BIND_SERVICE add.

`privileged` profile performs parsing/structural scan but emits no PSS violations.

## Determinism

- Files are discovered with `rglob` + sort.
- Findings are sorted by `(source, resource, rule_id, location, message)`.
- SARIF rules are emitted in first-seen finding order; JSON includes stable summary counts.
- No timestamps, no random IDs, no network calls.

## Security posture

- No network access, no telemetry, no shelling out.
- YAML loaded with `yaml.safe_load` / `safe_load_all`.
- Policy schema rejects unknown keys to prevent silent ignore mistakes.
- Semgrep default rules and Ruff security checks gate releases.

## Exit codes

- `0` — no findings at/above `--fail-on` threshold (and no parse errors).
- `2` — findings at/above threshold.
- `1` — usage, parse, IO, or invalid policy error.

## Extension points

- Add rules by extending `rules.RULES` and evaluator branches.
- Add formats by implementing a renderer and wiring CLI `--format`.
- Add policy selectors (e.g. namespace) without breaking existing schema.
