# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-22

### Added
- Initial release of `baysoz-pssgate` by Baysöz Labs (`baysozlabs@proton.me`).
- Offline Kubernetes Pod Security Standards scanner for baseline and restricted profiles.
- Stable rule IDs (`PSS001`-`PSS012`, `PSS101`-`PSS107`) with deterministic findings.
- YAML multi-document and directory scanning for Pod/Workload/CronJob manifests.
- Policy ignore file with strict schema validation.
- Text, JSON, and SARIF 2.1.0 report outputs.
- CLI with `--profile`, `--format`, `--output`, `--fail-on`, and `--policy`.
- Pytest suite, Ruff configuration, and GitHub Actions CI.
