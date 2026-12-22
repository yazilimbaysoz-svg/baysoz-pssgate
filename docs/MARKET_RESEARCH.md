# Market Research — baysoz-pssgate

**Product:** baysoz-pssgate — Offline Kubernetes Pod Security Standards (PSS) conformance oracle  
**Author:** Baysöz Labs (`baysozlabs@proton.me`)  
**Date:** 2026-12-22

## Problem

Kubernetes Pod Security Standards (PSS) replaced PodSecurityPolicy (removed in v1.25) as the built-in admission control model. In practice, platform teams still ship insecure workload manifests because:

1. **Admission is too late.** Pod Security Admission (PSA) rejects at apply time, after CI has built images and after manifests have merged. Teams need a deterministic pre-merge gate that fails fast in CI with actionable evidence.
2. **Existing scanners are broad but not PSS-precise.** General scanners (kube-linter, Kubesec, Checkov, Polaris) mix hundreds of rules with varying mappings to PSS. When an audit asks "do we enforce the restricted profile?", teams cannot produce a focused, deterministic answer tied to the official PSS controls.
3. **Policy drift across repos.** Platform teams maintain many repos (Helm-rendered manifests, kustomize outputs, raw YAML). Without an offline, zero-cluster oracle, the same forbidden field (`hostNetwork`, `privileged`, missing `seccompProfile`) slips through in different repos.
4. **Air-gapped / regulated environments.** Many clusters cannot call external SaaS scanners. A local, offline CLI with SARIF output fits existing CI and GitHub code scanning without network dependencies.
5. **Noisy migrations from baseline to restricted.** Teams moving to the `restricted` profile need a tool that reports exactly which controls block them (drop ALL caps, runAsNonRoot, seccomp, allowPrivilegeEscalation, volume types) with stable rule IDs for baselining.

## Ecosystem scan (live GitHub signals)

- `vicziani/psachecker` (Go, ~15 stars) determines a workload's PSS level but is not positioned as a CI SARIF oracle with explicit rule IDs and policy suppressions.
- `ctrlplane/kubernetes-job-agent` (TypeScript) includes PSA labeling logic, not a manifest conformance oracle.
- General linters dominate (kube-linter, Polaris) but they are not PSS-specific oracles and often require cluster context or large rule bundles.
- There is no small, offline, deterministic PSS-only oracle in the Baysöz Labs portfolio and no existing `baysoz-pssgate` repository.

## Target users

- Platform/SRE engineers enforcing PSS across fleet repos.
- Security engineers auditing workload hardening before admission.
- DevOps teams adding a lightweight CI gate without running a cluster.
- Regulated/offline environments requiring zero telemetry.

## Differentiation

- **PSS-native rule catalog.** Stable `PSSxxx` rule IDs mapped to baseline/restricted controls (host namespaces, privileged, capabilities, hostPath, hostPorts, procMount, seccomp, sysctls, AppArmor/SELinux, volumes, allowPrivilegeEscalation, runAsNonRoot/runAsUser, seccomp required, drop ALL).
- **Deterministic & offline.** Pure Python + PyYAML, no network, stable ordering, same input => same output.
- **CI-grade outputs.** Text for humans, JSON for automation, SARIF 2.1.0 for GitHub code scanning.
- **Policy suppressions.** Explicit, auditable ignore rules (by rule/resource) with unknown-key rejection to prevent silent misconfig.
- **Directory & multi-doc support.** Scans real repo layouts (`*.yaml`/`*.yml`) and multi-document YAML.
- **Workload-aware.** Evaluates Pod specs inside Pod, Deployment, DaemonSet, StatefulSet, ReplicaSet, Job, CronJob templates.

## Why now (2026-2027)

- PSA is default-on in modern clusters; organizations are migrating legacy workloads to baseline/restricted.
- Supply-chain and platform-audit pressure (SLSA-adjacent posture, internal controls) makes "prove PSS compliance in CI" a recurring requirement.
- AI-generated manifests increase the rate of insecure defaults (privileged, missing seccomp/runAsNonRoot), making deterministic static gates more valuable.

## Risk / scope boundaries

- Static manifest analysis only (no cluster access, no runtime).
- Evaluates Pod spec controls; does not claim full admission-controller parity for edge cases outside the PSS control set.
- YAML input only (JSON-in-YAML supported by YAML parser); no Helm rendering.

## Success criteria

- Detects the core PSS baseline/restricted violations with stable IDs.
- Produces SARIF 2.1.0 accepted by CI.
- Zero Ruff/Semgrep findings; tests pass on Python 3.13.
- CLI and metadata clearly attribute Baysöz Labs (`baysozlabs@proton.me`).
