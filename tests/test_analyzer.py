# Baysoz-pssgate tests — Baysöz Labs <baysozlabs@proton.me>
from __future__ import annotations

from baysoz_pssgate.analyzer import load_yaml_documents, scan_documents


def scan_yaml(text: str, profile: str = "baseline"):
    docs = load_yaml_documents(text, "test.yaml")
    return scan_documents(docs, "test.yaml", profile=profile)


def test_clean_baseline_pod_passes():
    y = """
apiVersion: v1
kind: Pod
metadata:
  name: ok
spec:
  containers:
  - name: app
    image: busybox:1.36
"""
    r = scan_yaml(y, "baseline")
    assert r.pods_scanned == 1
    assert r.findings == []


def test_host_network_baseline_fails():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  hostNetwork: true
  containers:
  - name: app
    image: busybox
"""
    r = scan_yaml(y, "baseline")
    ids = [f.rule_id for f in r.findings]
    assert "PSS002" in ids


def test_privileged_container_baseline_fails():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  containers:
  - name: app
    image: busybox
    securityContext:
      privileged: true
"""
    r = scan_yaml(y, "baseline")
    assert any(f.rule_id == "PSS003" for f in r.findings)


def test_disallowed_capability_baseline():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  containers:
  - name: app
    image: busybox
    securityContext:
      capabilities:
        add: ["NET_ADMIN"]
"""
    r = scan_yaml(y, "baseline")
    assert any(f.rule_id == "PSS004" and "NET_ADMIN" in f.message for f in r.findings)


def test_allowed_baseline_capability_ok():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: ok}
spec:
  containers:
  - name: app
    image: busybox
    securityContext:
      capabilities:
        add: ["NET_BIND_SERVICE"]
"""
    r = scan_yaml(y, "baseline")
    assert not any(f.rule_id == "PSS004" for f in r.findings)


def test_hostpath_baseline_fails():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  volumes:
  - name: host
    hostPath: {path: /var/lib}
  containers:
  - name: app
    image: busybox
"""
    r = scan_yaml(y)
    assert any(f.rule_id == "PSS005" for f in r.findings)


def test_hostport_warning():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  containers:
  - name: app
    image: busybox
    ports:
    - containerPort: 80
      hostPort: 8080
"""
    r = scan_yaml(y)
    f = [x for x in r.findings if x.rule_id == "PSS006"]
    assert len(f) == 1
    assert f[0].severity == "warning"


def test_proc_mount_unmasked():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  containers:
  - name: app
    image: busybox
    securityContext:
      procMount: Unmasked
"""
    r = scan_yaml(y)
    assert any(f.rule_id == "PSS010" for f in r.findings)


def test_seccomp_unconfined_baseline():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  containers:
  - name: app
    image: busybox
    securityContext:
      seccompProfile:
        type: Unconfined
"""
    r = scan_yaml(y)
    assert any(f.rule_id == "PSS011" for f in r.findings)


def test_unsafe_sysctl():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  securityContext:
    sysctls:
    - name: kernel.msgmax
      value: "65536"
  containers:
  - name: app
    image: busybox
"""
    r = scan_yaml(y)
    assert any(f.rule_id == "PSS012" for f in r.findings)


def test_safe_sysctl_allowed():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: ok}
spec:
  securityContext:
    sysctls:
    - name: net.ipv4.tcp_syncookies
      value: "1"
  containers:
  - name: app
    image: busybox
"""
    r = scan_yaml(y)
    assert not any(f.rule_id == "PSS012" for f in r.findings)


def test_restricted_requires_seccomp_and_drop_all_and_nonroot():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  containers:
  - name: app
    image: busybox
"""
    r = scan_yaml(y, "restricted")
    ids = {f.rule_id for f in r.findings}
    assert "PSS102" in ids
    assert "PSS103" in ids
    assert "PSS105" in ids
    assert "PSS106" in ids


def test_restricted_clean_pod_passes():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: good}
spec:
  securityContext:
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: busybox
    securityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      capabilities:
        drop: ["ALL"]
"""
    r = scan_yaml(y, "restricted")
    assert r.findings == [], [f.to_dict() for f in r.findings]


def test_restricted_disallows_extra_capability():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  securityContext:
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: busybox
    securityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      capabilities:
        drop: ["ALL"]
        add: ["NET_ADMIN"]
"""
    r = scan_yaml(y, "restricted")
    assert any(f.rule_id == "PSS107" for f in r.findings)


def test_restricted_volume_type():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  volumes:
  - name: x
    hostPath: {path: /tmp}
  containers:
  - name: app
    image: busybox
    securityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      capabilities:
        drop: ["ALL"]
  securityContext:
    seccompProfile: {type: RuntimeDefault}
"""
    r = scan_yaml(y, "restricted")
    # hostPath is PSS005 (baseline) and also PSS101 (restricted)
    ids = {f.rule_id for f in r.findings}
    assert "PSS005" in ids
    assert "PSS101" in ids


def test_deployment_template_scanned():
    y = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: app
        image: nginx
        securityContext:
          privileged: true
"""
    r = scan_yaml(y, "baseline")
    assert r.pods_scanned == 1
    assert any(f.rule_id == "PSS003" and f.resource == "Deployment/web" for f in r.findings)


def test_cronjob_template_scanned():
    y = """
apiVersion: batch/v1
kind: CronJob
metadata: {name: cj}
spec:
  schedule: "*/5 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          hostPID: true
          containers:
          - name: c
            image: busybox
"""
    r = scan_yaml(y)
    assert r.pods_scanned == 1
    assert any(f.rule_id == "PSS002" for f in r.findings)


def test_multi_doc():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: a}
spec:
  containers: [{name: c, image: busybox}]
---
apiVersion: v1
kind: Pod
metadata: {name: b}
spec:
  hostIPC: true
  containers: [{name: c, image: busybox}]
"""
    r = scan_yaml(y)
    assert r.objects_scanned == 2
    assert r.pods_scanned == 2
    assert any(f.resource == "Pod/b" and f.rule_id == "PSS002" for f in r.findings)


def test_apparmor_annotation_unconfined():
    y = """
apiVersion: v1
kind: Pod
metadata:
  name: bad
  annotations:
    container.apparmor.security.beta.kubernetes.io/app: unconfined
spec:
  containers:
  - name: app
    image: busybox
"""
    r = scan_yaml(y)
    assert any(f.rule_id == "PSS007" for f in r.findings)


def test_run_as_user_zero_restricted():
    y = """
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  securityContext:
    seccompProfile: {type: RuntimeDefault}
  containers:
  - name: app
    image: busybox
    securityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      runAsUser: 0
      capabilities: {drop: ["ALL"]}
"""
    r = scan_yaml(y, "restricted")
    assert any(f.rule_id == "PSS104" for f in r.findings)
