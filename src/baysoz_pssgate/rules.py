"""Pod Security Standards rule catalog.

Profiles modeled after Kubernetes Pod Security Standards (v1.31 control names):
- baseline: prevents known privilege escalations
- restricted: hardening best practice

Rule IDs are stable for CI baselining.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str  # error|warning|note
    profile: str  # baseline|restricted
    description: str


RULES: dict[str, Rule] = {r.rule_id: r for r in [
    # Baseline
    Rule("PSS001", "HostProcess containers disallowed", "error", "baseline",
         "Windows hostProcess containers must not be enabled."),
    Rule("PSS002", "Host namespaces disallowed", "error", "baseline",
         "hostNetwork, hostPID, and hostIPC must not be true."),
    Rule("PSS003", "Privileged containers disallowed", "error", "baseline",
         "Containers must not set securityContext.privileged=true."),
    Rule("PSS004", "Disallowed capabilities added", "error", "baseline",
         "Only baseline-allowed capabilities may be added."),
    Rule("PSS005", "HostPath volumes disallowed", "error", "baseline",
         "hostPath volumes must not be used."),
    Rule("PSS006", "Host ports disallowed", "warning", "baseline",
         "Host ports should not be used."),
    Rule("PSS007", "AppArmor profile unconfined disallowed", "error", "baseline",
         "AppArmor must not be set to unconfined."),
    Rule("PSS008", "SELinux custom type disallowed", "error", "baseline",
         "SELinux type must be in the allowed baseline set."),
    Rule("PSS009", "SELinux user/role disallowed", "error", "baseline",
         "SELinux user and role must not be set."),
    Rule("PSS010", "ProcMount must be Default", "error", "baseline",
         "procMount must not be Unmasked."),
    Rule("PSS011", "Unsafe seccomp profile disallowed", "error", "baseline",
         "seccompProfile type must not be Unconfined."),
    Rule("PSS012", "Unsafe sysctls disallowed", "error", "baseline",
         "Only safe sysctls are allowed."),
    # Restricted
    Rule("PSS101", "Volume types restricted", "error", "restricted",
         "Only allowed volume types may be used under restricted profile."),
    Rule("PSS102", "Privilege escalation must be disallowed", "error", "restricted",
         "allowPrivilegeEscalation must be explicitly set to false."),
    Rule("PSS103", "Running as non-root required", "error", "restricted",
         "runAsNonRoot must be true at pod or container level and runAsUser must not be 0."),
    Rule("PSS104", "RunAsUser 0 disallowed", "error", "restricted",
         "runAsUser must not be 0."),
    Rule("PSS105", "Seccomp profile required", "error", "restricted",
         "seccompProfile must be RuntimeDefault or Localhost."),
    Rule("PSS106", "Capabilities must drop ALL", "error", "restricted",
         "Containers must drop ALL capabilities."),
    Rule("PSS107", "Restricted capabilities adds only NET_BIND_SERVICE", "error", "restricted",
         "Only NET_BIND_SERVICE may be added under restricted profile."),
]}

BASELINE_ALLOWED_CAPS = {
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL",
    "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
}

# (kept for reference; evaluation uses SAFE_SYSCTLS_EXACT/SAFE_SYSCTL_NAMESPACES)
SAFE_SYSCTLS_EXACT = {
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range",
    "net.ipv4.ip_unprivileged_port_start",
}
# Per K8s PSS: safe sysctls are the named ones or tcp_keepalive_* / ip_local_reserved_ports patterns
SAFE_SYSCTL_NAMESPACES = (
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.ip_local_reserved_ports",
)

ALLOWED_SELINUX_TYPES = {
    "",
    "container_t",
    "container_init_t",
    "container_kvm_t",
    "container_engine_t",
}

RESTRICTED_VOLUME_TYPES = {
    "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral",
    "persistentVolumeClaim", "projected", "secret",
}

PROFILE_ORDER = {"privileged": 0, "baseline": 1, "restricted": 2}


def is_safe_sysctl(name: str) -> bool:
    if name in SAFE_SYSCTLS_EXACT:
        return True
    for prefix in SAFE_SYSCTL_NAMESPACES:
        if name == prefix or name.startswith(prefix + "."):
            return True
    # also allow net.ipv4.ip_local_reserved_ports (exact) and kernel.shm_rmid_forced
    if name in ("net.ipv4.ip_local_reserved_ports", "kernel.shm_rmid_forced"):
        return True
    return False
