"""Manifest parsing and PSS evaluation engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import yaml

from .rules import (
    ALLOWED_SELINUX_TYPES,
    BASELINE_ALLOWED_CAPS,
    PROFILE_ORDER,
    RESTRICTED_VOLUME_TYPES,
    RULES,
    is_safe_sysctl,
)


@dataclass
class Finding:
    rule_id: str
    severity: str
    profile: str
    resource: str
    location: str
    message: str
    title: str
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "profile": self.profile,
            "title": self.title,
            "resource": self.resource,
            "location": self.location,
            "message": self.message,
            "source": self.source,
        }

    def sort_key(self) -> tuple[str, str, str, str, str]:
        return (self.source, self.resource, self.rule_id, self.location, self.message)


@dataclass
class ScanResult:
    source: str
    profile: str
    findings: list[Finding] = field(default_factory=list)
    objects_scanned: int = 0
    pods_scanned: int = 0
    errors: list[str] = field(default_factory=list)


def _resource_id(doc: dict[str, Any]) -> str:
    kind = str(doc.get("kind", "Unknown"))
    meta = doc.get("metadata") or {}
    name = str(meta.get("name", "<unnamed>"))
    ns = meta.get("namespace")
    if ns:
        return f"{kind}/{ns}/{name}"
    return f"{kind}/{name}"


def _get_pod_spec(doc: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    kind = str(doc.get("kind", ""))
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None, ""
    if kind == "Pod":
        return spec, "spec"
    # Workload types with pod template
    template = spec.get("template")
    if isinstance(template, dict):
        t_spec = template.get("spec")
        if isinstance(t_spec, dict):
            return t_spec, "spec.template.spec"
    # CronJob
    job_template = spec.get("jobTemplate")
    if isinstance(job_template, dict):
        jt_spec = job_template.get("spec")
        if isinstance(jt_spec, dict):
            t = jt_spec.get("template")
            if isinstance(t, dict):
                t_spec = t.get("spec")
                if isinstance(t_spec, dict):
                    return t_spec, "spec.jobTemplate.spec.template.spec"
    return None, ""


def _iter_containers(pod_spec: dict[str, Any]) -> list[tuple[str, dict[str, Any], str]]:
    out: list[tuple[str, dict[str, Any], str]] = []
    for field_name, label in [
        ("containers", "containers"),
        ("initContainers", "initContainers"),
        ("ephemeralContainers", "ephemeralContainers"),
    ]:
        items = pod_spec.get(field_name)
        if not isinstance(items, list):
            continue
        for i, c in enumerate(items):
            if isinstance(c, dict):
                name = str(c.get("name", f"[{i}]"))
                out.append((name, c, f"{label}[{name}]"))
    return out


def _add(
    findings: list[Finding],
    rule_id: str,
    resource: str,
    location: str,
    message: str,
) -> None:
    rule = RULES[rule_id]
    findings.append(
        Finding(
            rule_id=rule_id,
            severity=rule.severity,
            profile=rule.profile,
            resource=resource,
            location=location,
            message=message,
            title=rule.title,
        )
    )


def _profile_at_least(selected: str, rule_profile: str) -> bool:
    return PROFILE_ORDER[selected] >= PROFILE_ORDER[rule_profile]


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _normalize_cap(cap: str) -> str:
    return cap.strip().upper()


def _get_security_context(obj: dict[str, Any]) -> dict[str, Any]:
    return _as_dict(obj.get("securityContext"))


def _pod_seccomp(pod_spec: dict[str, Any]) -> dict[str, Any]:
    return _as_dict(_get_security_context(pod_spec).get("seccompProfile"))


def _container_seccomp(container: dict[str, Any]) -> dict[str, Any]:
    return _as_dict(_get_security_context(container).get("seccompProfile"))


def _effective_seccomp(pod_spec: dict[str, Any], container: dict[str, Any]) -> dict[str, Any]:
    c = _container_seccomp(container)
    if c:
        return c
    return _pod_seccomp(pod_spec)


def _effective_run_as_non_root(pod_spec: dict[str, Any], container: dict[str, Any]) -> Any:
    c_sc = _get_security_context(container)
    if "runAsNonRoot" in c_sc:
        return c_sc.get("runAsNonRoot")
    p_sc = _get_security_context(pod_spec)
    return p_sc.get("runAsNonRoot")


def _effective_run_as_user(pod_spec: dict[str, Any], container: dict[str, Any]) -> Any:
    c_sc = _get_security_context(container)
    if "runAsUser" in c_sc:
        return c_sc.get("runAsUser")
    p_sc = _get_security_context(pod_spec)
    return p_sc.get("runAsUser")


def evaluate_pod_spec(
    pod_spec: dict[str, Any],
    base_path: str,
    resource: str,
    profile: str,
    pod_meta: dict[str, Any] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    p_sc = _get_security_context(pod_spec)

    # --- Baseline ---
    if _profile_at_least(profile, "baseline"):
        # PSS001 hostProcess
        for name, c, cpath in _iter_containers(pod_spec):
            c_sc = _get_security_context(c)
            win = _as_dict(c_sc.get("windowsOptions"))
            pod_win = _as_dict(p_sc.get("windowsOptions"))
            if win.get("hostProcess") is True or pod_win.get("hostProcess") is True:
                _add(
                    findings,
                    "PSS001",
                    resource,
                    f"{base_path}.{cpath}.securityContext.windowsOptions.hostProcess",
                    f"Container '{name}' allows hostProcess.",
                )

        # PSS002 host namespaces
        for field_name in ("hostNetwork", "hostPID", "hostIPC"):
            if pod_spec.get(field_name) is True:
                _add(
                    findings,
                    "PSS002",
                    resource,
                    f"{base_path}.{field_name}",
                    f"Pod sets {field_name}=true.",
                )

        # PSS003 privileged
        for name, c, cpath in _iter_containers(pod_spec):
            c_sc = _get_security_context(c)
            if c_sc.get("privileged") is True:
                _add(
                    findings,
                    "PSS003",
                    resource,
                    f"{base_path}.{cpath}.securityContext.privileged",
                    f"Container '{name}' is privileged.",
                )

        # PSS004 capabilities
        for name, c, cpath in _iter_containers(pod_spec):
            c_sc = _get_security_context(c)
            caps = _as_dict(c_sc.get("capabilities"))
            adds = [_normalize_cap(str(x)) for x in _as_list(caps.get("add"))]
            bad = [a for a in adds if a and a != "ALL" and a not in BASELINE_ALLOWED_CAPS]
            # ALL is definitely not baseline-allowed
            if "ALL" in adds:
                bad = ["ALL"] + [b for b in bad if b != "ALL"]
            for cap in bad:
                _add(
                    findings,
                    "PSS004",
                    resource,
                    f"{base_path}.{cpath}.securityContext.capabilities.add",
                    f"Container '{name}' adds disallowed capability '{cap}'.",
                )

        # PSS005 hostPath
        for i, vol in enumerate(_as_list(pod_spec.get("volumes"))):
            if isinstance(vol, dict) and "hostPath" in vol:
                vname = vol.get("name", f"[{i}]")
                _add(
                    findings,
                    "PSS005",
                    resource,
                    f"{base_path}.volumes[{vname}].hostPath",
                    f"Volume '{vname}' uses hostPath.",
                )

        # PSS006 hostPorts
        for name, c, cpath in _iter_containers(pod_spec):
            for j, port in enumerate(_as_list(c.get("ports"))):
                if isinstance(port, dict):
                    hp = port.get("hostPort")
                    if isinstance(hp, int) and hp != 0:
                        _add(
                            findings,
                            "PSS006",
                            resource,
                            f"{base_path}.{cpath}.ports[{j}].hostPort",
                            f"Container '{name}' exposes hostPort {hp}.",
                        )

        # PSS007 AppArmor
        for name, c, cpath in _iter_containers(pod_spec):
            c_sc = _get_security_context(c)
            aa = _as_dict(c_sc.get("appArmorProfile"))
            aa_type = str(aa.get("type", ""))
            if aa_type == "Unconfined":
                _add(
                    findings,
                    "PSS007",
                    resource,
                    f"{base_path}.{cpath}.securityContext.appArmorProfile.type",
                    f"Container '{name}' sets AppArmor type Unconfined.",
                )
        pod_aa = _as_dict(p_sc.get("appArmorProfile"))
        if str(pod_aa.get("type", "")) == "Unconfined":
            _add(
                findings,
                "PSS007",
                resource,
                f"{base_path}.securityContext.appArmorProfile.type",
                "Pod sets AppArmor type Unconfined.",
            )
        ann = _as_dict((pod_meta or {}).get("annotations"))
        for k, v in ann.items():
            if str(k).startswith("container.apparmor.security.beta.kubernetes.io/"):
                if str(v) == "unconfined":
                    cname = str(k).rsplit("/", 1)[-1]
                    _add(
                        findings,
                        "PSS007",
                        resource,
                        f"metadata.annotations.{k}",
                        f"Container '{cname}' sets AppArmor annotation to unconfined.",
                    )

        # PSS008 SELinux type
        def _check_selinux_type(sc: dict[str, Any], loc: str, who: str) -> None:
            se = _as_dict(sc.get("seLinuxOptions"))
            if not se:
                return
            t = se.get("type")
            if t is not None and str(t) not in ALLOWED_SELINUX_TYPES:
                _add(
                    findings,
                    "PSS008",
                    resource,
                    f"{loc}.securityContext.seLinuxOptions.type",
                    f"{who} sets disallowed SELinux type '{t}'.",
                )
        _check_selinux_type(p_sc, base_path, "Pod")
        for name, c, cpath in _iter_containers(pod_spec):
            _check_selinux_type(
                _get_security_context(c), f"{base_path}.{cpath}", f"Container '{name}'"
            )

        # PSS009 SELinux user/role
        def _check_selinux_user_role(sc: dict[str, Any], loc: str, who: str) -> None:
            se = _as_dict(sc.get("seLinuxOptions"))
            if not se:
                return
            for field_name in ("user", "role"):
                if se.get(field_name):
                    _add(
                        findings,
                        "PSS009",
                        resource,
                        f"{loc}.securityContext.seLinuxOptions.{field_name}",
                        f"{who} sets SELinux {field_name} which is not allowed.",
                    )
        _check_selinux_user_role(p_sc, base_path, "Pod")
        for name, c, cpath in _iter_containers(pod_spec):
            _check_selinux_user_role(
                _get_security_context(c),
                f"{base_path}.{cpath}",
                f"Container '{name}'",
            )

        # PSS010 procMount
        for name, c, cpath in _iter_containers(pod_spec):
            c_sc = _get_security_context(c)
            pm = c_sc.get("procMount")
            if isinstance(pm, str) and pm != "Default":
                _add(
                    findings,
                    "PSS010",
                    resource,
                    f"{base_path}.{cpath}.securityContext.procMount",
                    f"Container '{name}' sets procMount={pm} (must be Default).",
                )

        # PSS011 seccomp
        # pod level
        pod_sec = _pod_seccomp(pod_spec)
        if pod_sec.get("type") == "Unconfined":
            _add(
                findings,
                "PSS011",
                resource,
                f"{base_path}.securityContext.seccompProfile.type",
                "Pod seccompProfile type is Unconfined.",
            )
        for name, c, cpath in _iter_containers(pod_spec):
            c_sec = _container_seccomp(c)
            if c_sec.get("type") == "Unconfined":
                _add(
                    findings,
                    "PSS011",
                    resource,
                    f"{base_path}.{cpath}.securityContext.seccompProfile.type",
                    f"Container '{name}' seccompProfile type is Unconfined.",
                )

        # PSS012 sysctls
        for i, sysctl in enumerate(_as_list(p_sc.get("sysctls"))):
            if isinstance(sysctl, dict):
                sname = str(sysctl.get("name", ""))
                if sname and not is_safe_sysctl(sname):
                    _add(
                        findings,
                        "PSS012",
                        resource,
                        f"{base_path}.securityContext.sysctls[{i}].name",
                        f"Pod uses unsafe sysctl '{sname}'.",
                    )

    # --- Restricted ---
    if _profile_at_least(profile, "restricted"):
        # PSS101 volume types
        for i, vol in enumerate(_as_list(pod_spec.get("volumes"))):
            if not isinstance(vol, dict):
                continue
            vname = str(vol.get("name", f"[{i}]"))
            vkeys = [k for k in vol.keys() if k != "name"]
            # volume type is any key other than name
            bad_types = [k for k in vkeys if k not in RESTRICTED_VOLUME_TYPES]
            for vt in bad_types:
                _add(
                    findings,
                    "PSS101",
                    resource,
                    f"{base_path}.volumes[{vname}]",
                    f"Volume '{vname}' uses disallowed type '{vt}' under restricted profile.",
                )

        # PSS102 allowPrivilegeEscalation must be false
        for name, c, cpath in _iter_containers(pod_spec):
            c_sc = _get_security_context(c)
            ape = c_sc.get("allowPrivilegeEscalation")
            # Must be explicitly false (hostProcess edge handled by PSS001).
            if ape is not False:
                _add(
                    findings,
                    "PSS102",
                    resource,
                    f"{base_path}.{cpath}.securityContext.allowPrivilegeEscalation",
                    f"Container '{name}' must set allowPrivilegeEscalation=false.",
                )

        # PSS103/104 runAsNonRoot / runAsUser
        for name, c, cpath in _iter_containers(pod_spec):
            eff_non_root = _effective_run_as_non_root(pod_spec, c)
            eff_user = _effective_run_as_user(pod_spec, c)
            # PSS104
            if isinstance(eff_user, int) and eff_user == 0:
                _add(
                    findings,
                    "PSS104",
                    resource,
                    f"{base_path}.{cpath}.securityContext.runAsUser",
                    f"Container '{name}' sets runAsUser=0.",
                )
            # PSS103
            if eff_non_root is not True:
                # PSS restricted requires runAsNonRoot=true explicitly.
                _add(
                    findings,
                    "PSS103",
                    resource,
                    f"{base_path}.{cpath}.securityContext.runAsNonRoot",
                    f"Container '{name}' must set runAsNonRoot=true (pod or container level).",
                )

        # PSS105 seccomp required
        for name, c, cpath in _iter_containers(pod_spec):
            eff = _effective_seccomp(pod_spec, c)
            t = eff.get("type")
            if t not in ("RuntimeDefault", "Localhost"):
                # Unconfined is also caught by PSS011; flag here for restricted context.
                if t == "Unconfined":
                    _add(
                        findings,
                        "PSS105",
                        resource,
                        f"{base_path}.{cpath}.securityContext.seccompProfile.type",
                        (
                            f"Container '{name}' must set seccompProfile to RuntimeDefault "
                            "or Localhost."
                        ),
                    )
                else:
                    _add(
                        findings,
                        "PSS105",
                        resource,
                        f"{base_path}.{cpath}.securityContext.seccompProfile",
                        (
                            f"Container '{name}' must define seccompProfile "
                            "(RuntimeDefault or Localhost)."
                        ),
                    )

        # PSS106 capabilities must drop ALL
        for name, c, cpath in _iter_containers(pod_spec):
            c_sc = _get_security_context(c)
            caps = _as_dict(c_sc.get("capabilities"))
            drops = [_normalize_cap(str(x)) for x in _as_list(caps.get("drop"))]
            if "ALL" not in drops:
                _add(
                    findings,
                    "PSS106",
                    resource,
                    f"{base_path}.{cpath}.securityContext.capabilities.drop",
                    f"Container '{name}' must drop ALL capabilities.",
                )

        # PSS107 restricted cap adds
        for name, c, cpath in _iter_containers(pod_spec):
            c_sc = _get_security_context(c)
            caps = _as_dict(c_sc.get("capabilities"))
            adds = [_normalize_cap(str(x)) for x in _as_list(caps.get("add"))]
            bad = [a for a in adds if a and a != "NET_BIND_SERVICE"]
            for cap in bad:
                _add(
                    findings,
                    "PSS107",
                    resource,
                    f"{base_path}.{cpath}.securityContext.capabilities.add",
                    (
                        f"Container '{name}' adds '{cap}'; only NET_BIND_SERVICE is allowed "
                        "under restricted profile."
                    ),
                )

    return findings


def scan_documents(
    docs: list[dict[str, Any]],
    source: str,
    profile: str = "baseline",
) -> ScanResult:
    result = ScanResult(source=source, profile=profile)
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        if "kind" not in doc:
            continue
        result.objects_scanned += 1
        pod_spec, base_path = _get_pod_spec(doc)
        if pod_spec is None:
            continue
        result.pods_scanned += 1
        res = _resource_id(doc)
        pod_meta = _as_dict(doc.get("metadata"))
        # For workload kinds, pod template metadata carries annotations
        template = _as_dict(_as_dict(doc.get("spec")).get("template"))
        if template:
            pod_meta = _as_dict(template.get("metadata")) or pod_meta
        for f in evaluate_pod_spec(pod_spec, base_path, res, profile, pod_meta=pod_meta):
            f.source = source
            result.findings.append(f)
    result.findings.sort(key=lambda f: f.sort_key())
    return result


def load_yaml_documents(text: str, source: str) -> list[dict[str, Any]]:
    try:
        loaded = list(yaml.safe_load_all(text))
    except yaml.YAMLError as e:
        raise ValueError(f"{source}: YAML parse error: {e}") from e
    docs: list[dict[str, Any]] = []
    for item in loaded:
        if item is None:
            continue
        if isinstance(item, dict):
            docs.append(item)
        # ignore non-dict docs (e.g. scalar/list top-level) deterministically
    return docs
