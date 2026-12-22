"""Policy allowlist/ignore handling."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import yaml

from .analyzer import Finding


@dataclass(frozen=True)
class IgnoreRule:
    rule_id: str | None = None
    resource: str | None = None
    resource_kind: str | None = None
    resource_name: str | None = None
    reason: str = ""

    def matches(self, finding: Finding) -> bool:
        if self.rule_id and self.rule_id != finding.rule_id:
            return False
        if self.resource and self.resource != finding.resource:
            return False
        if self.resource_kind or self.resource_name:
            # resource format: Kind/name or Kind/ns/name
            parts = finding.resource.split("/")
            kind = parts[0] if parts else ""
            name = parts[-1] if parts else ""
            if self.resource_kind and self.resource_kind != kind:
                return False
            if self.resource_name and self.resource_name != name:
                return False
        # must match at least one selector
        if not any([self.rule_id, self.resource, self.resource_kind, self.resource_name]):
            return False
        return True


def load_policy(text: str, source: str) -> list[IgnoreRule]:
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise ValueError(f"{source}: policy YAML parse error: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"{source}: policy must be a YAML mapping")
    ignores_raw = data.get("ignore", [])
    if ignores_raw is None:
        ignores_raw = []
    if not isinstance(ignores_raw, list):
        raise ValueError(f"{source}: policy.ignore must be a list")
    rules: list[IgnoreRule] = []
    for i, item in enumerate(ignores_raw):
        if not isinstance(item, dict):
            raise ValueError(f"{source}: policy.ignore[{i}] must be a mapping")
        known = {"rule_id", "resource", "resource_kind", "resource_name", "reason"}
        unknown = set(item.keys()) - known
        if unknown:
            raise ValueError(f"{source}: policy.ignore[{i}] has unknown keys: {sorted(unknown)}")
        rule = IgnoreRule(
            rule_id=_opt_str(item.get("rule_id")),
            resource=_opt_str(item.get("resource")),
            resource_kind=_opt_str(item.get("resource_kind")),
            resource_name=_opt_str(item.get("resource_name")),
            reason=str(item.get("reason", "")),
        )
        if not any([rule.rule_id, rule.resource, rule.resource_kind, rule.resource_name]):
            raise ValueError(f"{source}: policy.ignore[{i}] must specify at least one selector")
        rules.append(rule)
    return rules


def _opt_str(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


def apply_policy(
    findings: list[Finding], ignores: list[IgnoreRule]
) -> tuple[list[Finding], list[Finding]]:
    kept: list[Finding] = []
    suppressed: list[Finding] = []
    for f in findings:
        if any(rule.matches(f) for rule in ignores):
            suppressed.append(f)
        else:
            kept.append(f)
    return kept, suppressed
