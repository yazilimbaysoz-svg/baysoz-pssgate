# Security Policy — baysoz-pssgate

**Maintainer:** Baysöz Labs (`baysozlabs@proton.me`)

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Please report security issues privately to **baysozlabs@proton.me**.

Include:
- affected version (`baysoz-pssgate --version`)
- reproduction input (manifest/policy) if possible
- impact assessment
- suggested fix (optional)

We aim to acknowledge reports within 5 business days and provide a remediation timeline based on severity.

## Security design

- **Offline by default.** The tool performs no network requests and collects no telemetry.
- **Safe parsing.** YAML is parsed with `yaml.safe_load` / `safe_load_all`.
- **No code execution.** Manifests are treated as data; no templating engines or shell commands are executed.
- **Deterministic output.** Stable ordering reduces CI confusion and makes diffs auditable.
- **Strict policy schema.** Unknown policy keys are rejected to avoid accidental suppression.

## Supply chain

- Minimal runtime dependency: `PyYAML`.
- CI runs `ruff` and `semgrep --config p/default --error`.
- Releases should be built from tagged source with review.

## Scope notes

baysoz-pssgate is a static conformance oracle. A passing result does not guarantee runtime safety; it indicates the scanned manifests do not violate the implemented PSS rule catalog for the selected profile.
