from __future__ import annotations

from typing import Any

from security_analyzer.integrations.cloud.cli import ReadOnlyCli
from security_analyzer.integrations.cloud.assessor import _asset, _finding


def assess_kubernetes(cli: ReadOnlyCli, cfg: dict[str, Any]) -> tuple[list, list, dict]:
    assets, findings, operations = [], [], []
    contexts = cfg.get("contexts") or []
    namespaces = cfg.get("namespaces") or []
    if not contexts or not namespaces:
        return assets, findings, {"status": "SKIPPED", "reason": "explicit_contexts_and_namespaces_required"}
    current, meta = cli.text(["kubectl", "config", "current-context"])
    operations.append({"operation": "current_context", **meta})
    if meta.get("status") != "SUCCESS":
        return assets, findings, {"status": "FAILED", "reason": "kubectl_context_unavailable", "operations": operations}
    context = (current or "").strip()
    if context not in contexts:
        return assets, findings, {"status": "FAILED", "reason": "current_kubernetes_context_not_in_scope", "operations": operations}
    for namespace in namespaces:
        data, result = cli.json(["kubectl", "--context", context, "get",
            "pods,deployments,services,serviceaccounts,roles,rolebindings,networkpolicies",
            "--namespace", namespace, "-o", "json"])
        operations.append({"operation": "namespace_inventory", "namespace": namespace, **result})
        if not isinstance(data, dict):
            continue
        items = data.get("items") or []
        kinds_present = set()
        for item in items:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("kind") or "resource")
            meta_obj = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            name = str(meta_obj.get("name") or "unknown")
            ns = str(meta_obj.get("namespace") or namespace)
            if ns != namespace:
                continue
            resource = f"{context}:{ns}:{kind}:{name}"
            kinds_present.add(kind.lower())
            spec = item.get("spec") if isinstance(item.get("spec"), dict) else {}
            assets.append(_asset("kubernetes", kind.lower(), resource, context,
                {"namespace": ns, "labels": _safe_labels(meta_obj.get("labels")),
                 "spec_summary": _k8s_spec_summary(kind, spec, item)},
                exposure="PUBLIC" if kind == "Service" and spec.get("type") == "LoadBalancer" else "UNKNOWN"))
            if kind == "Pod":
                for container in (spec.get("containers") or []) + (spec.get("initContainers") or []):
                    if not isinstance(container, dict):
                        continue
                    cname = str(container.get("name") or "container")
                    sec = container.get("securityContext") if isinstance(container.get("securityContext"), dict) else {}
                    if sec.get("privileged") is True:
                        findings.append(_finding("k8s_runtime_privileged_container", "Running Kubernetes pod contains a privileged container",
                            "CRITICAL", "kubernetes", resource, f"Container {cname} has privileged=true.",
                            "Remove privileged mode and grant only the capabilities required.", evidence={"container": cname}))
                    caps = sec.get("capabilities") if isinstance(sec.get("capabilities"), dict) else {}
                    added = caps.get("add") or []
                    if isinstance(added, list) and any(str(x).upper() in {"SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE"} for x in added):
                        findings.append(_finding("k8s_runtime_dangerous_capability", "Running Kubernetes pod has a high-risk Linux capability",
                            "HIGH", "kubernetes", resource, f"Container {cname} adds a high-risk Linux capability.",
                            "Drop all capabilities and add only narrowly justified capabilities.", evidence={"container": cname}))
                    if sec.get("allowPrivilegeEscalation") is True:
                        findings.append(_finding("k8s_runtime_privilege_escalation", "Running Kubernetes pod permits privilege escalation",
                            "HIGH", "kubernetes", resource, f"Container {cname} allows privilege escalation.",
                            "Set allowPrivilegeEscalation=false.", evidence={"container": cname}))
            if kind == "Service" and spec.get("type") == "LoadBalancer":
                findings.append(_finding("k8s_runtime_load_balancer", "Kubernetes Service requests a LoadBalancer",
                    "MEDIUM", "kubernetes", resource, "Service type is LoadBalancer; actual public reachability depends on cloud networking.",
                    "Restrict ingress sources and verify whether the service should be externally reachable."))
            if kind == "Role":
                for rule in spec.get("rules") or []:
                    if isinstance(rule, dict) and "*" in (rule.get("verbs") or []) and "*" in (rule.get("resources") or []):
                        findings.append(_finding("k8s_wildcard_rbac_rule", "Kubernetes Role grants wildcard verbs and resources",
                            "HIGH", "kubernetes", resource, "A namespaced Role rule grants all verbs on all resources.",
                            "Replace wildcard permissions with the minimum verbs and resource names required."))
        if "networkpolicy" not in kinds_present:
            findings.append(_finding("k8s_namespace_without_networkpolicy", "No NetworkPolicy object was returned for an in-scope namespace",
                "LOW", "kubernetes", f"{context}:{namespace}", "No namespaced NetworkPolicy was present in the inventory response; CNI/global policies may still enforce segmentation.",
                "Confirm effective CNI policy and add default-deny plus explicit allow rules where appropriate."))
    if cfg.get("include_cluster_scoped") is True:
        data, result = cli.json(["kubectl", "--context", context, "get",
            "clusterroles,clusterrolebindings", "-o", "json"])
        operations.append({"operation": "cluster_rbac_inventory", **result})
        if isinstance(data, dict):
            for item in (data.get("items") or []):
                kind = str(item.get("kind") or "")
                meta_obj = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
                name = str(meta_obj.get("name") or "")
                resource = f"{context}:cluster:{kind}:{name}"
                assets.append(_asset("kubernetes", kind.lower(), resource, context, {"name": name, "scope": "cluster"}))
                if kind == "ClusterRole":
                    for rule in (item.get("rules") or []):
                        if isinstance(rule, dict) and "*" in (rule.get("verbs") or []) and "*" in (rule.get("resources") or []):
                            findings.append(_finding("k8s_cluster_wildcard_rbac", "ClusterRole grants wildcard permissions",
                                "HIGH", "kubernetes", resource, "ClusterRole contains verbs '*' and resources '*'.",
                                "Use narrowly scoped ClusterRoles and avoid wildcard grants."))
    return assets, findings, {
        "status": "SUCCESS" if any(x.get("status") == "SUCCESS" for x in operations) else "FAILED",
        "context": context, "namespaces": namespaces, "operations": operations,
    }


def assess_docker(cli: ReadOnlyCli, cfg: dict[str, Any]) -> tuple[list, list, dict]:
    contexts = cfg.get("contexts") or []
    if not contexts:
        return [], [], {"status": "SKIPPED", "reason": "explicit_docker_contexts_required"}
    current, meta = cli.text(["docker", "context", "show"])
    if meta.get("status") != "SUCCESS":
        return [], [], {"status": "FAILED", "reason": "docker_context_unavailable", "operations": [meta]}
    active = (current or "").strip()
    if active not in contexts:
        return [], [], {"status": "FAILED", "reason": "active_docker_context_not_in_scope", "operations": [meta]}
    assets, findings = [], []
    if cfg.get("inspect_containers") is not True:
        return assets, findings, {"status": "SUCCESS", "context": active,
                                  "reason": "runtime_container_inspection_disabled"}
    output, result = cli.text(["docker", "--context", active, "ps", "--all", "--no-trunc", "--format", "{{json .}}"])
    operations = [{"operation": "container_list", **result}]
    if output is None:
        return assets, findings, {"status": "FAILED", "context": active, "operations": operations}
    rows = []
    for line in output.splitlines():
        try:
            row = __import__("json").loads(line)
            if isinstance(row, dict):
                rows.append(row)
        except (ValueError, TypeError):
            continue
    ids = [str(row.get("ID") or "") for row in rows if row.get("ID")]
    if not ids:
        return assets, findings, {"status": "SUCCESS", "context": active, "operations": operations}
    inspected, inspect_meta = cli.json(["docker", "--context", active, "inspect", "--type", "container", *ids])
    operations.append({"operation": "container_inspect", **inspect_meta})
    if isinstance(inspected, list):
        for item in inspected:
            if not isinstance(item, dict):
                continue
            config = item.get("Config") if isinstance(item.get("Config"), dict) else {}
            host = item.get("HostConfig") if isinstance(item.get("HostConfig"), dict) else {}
            rid = str(item.get("Id") or "")
            name = str(item.get("Name") or "").lstrip("/")
            user = str(config.get("User") or "")
            privileged = host.get("Privileged") is True
            caps = host.get("CapAdd") or []
            network_mode = str(host.get("NetworkMode") or "")
            binds = [str(x) for x in (host.get("Binds") or [])]
            safe_config = {
                "name": name, "image": config.get("Image"), "user": user,
                "privileged": privileged, "cap_add": caps,
                "network_mode": network_mode, "binds": binds,
                "state": (item.get("State") or {}).get("Status"),
            }
            assets.append(_asset("docker", "container", rid, active, safe_config))
            if privileged:
                findings.append(_finding("docker_runtime_privileged_container", "Docker container is privileged",
                    "CRITICAL", "docker", rid, f"Container {name} has HostConfig.Privileged=true.",
                    "Remove privileged mode and grant only required capabilities."))
            if user in {"", "0", "root", "0:0"}:
                findings.append(_finding("docker_runtime_root_user", "Docker container runs as root or has no explicit user",
                    "MEDIUM", "docker", rid, f"Container {name} has Config.User={user or '<unset>'}.",
                    "Configure a dedicated non-root user in the image or runtime configuration."))
            if network_mode == "host":
                findings.append(_finding("docker_runtime_host_network", "Docker container uses host networking",
                    "MEDIUM", "docker", rid, f"Container {name} uses host network mode.",
                    "Use isolated bridge networks and publish only required ports."))
            if any("docker.sock" in bind or "containerd.sock" in bind for bind in binds):
                findings.append(_finding("docker_runtime_socket_mount", "Docker container mounts a container runtime socket",
                    "CRITICAL", "docker", rid, f"Container {name} mounts a host container-runtime socket.",
                    "Remove the runtime socket mount or replace it with a narrowly scoped API proxy."))
            if isinstance(caps, list) and any(str(x).upper() in {"SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE"} for x in caps):
                findings.append(_finding("docker_runtime_dangerous_capability", "Docker container has a high-risk Linux capability",
                    "HIGH", "docker", rid, f"Container {name} adds a high-risk capability.",
                    "Drop all capabilities and add only narrowly justified capabilities."))
    return assets, findings, {"status": "SUCCESS" if inspect_meta.get("status") == "SUCCESS" else "PARTIAL",
                              "context": active, "operations": operations}

def _safe_labels(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k)[:100]: str(v)[:200] for k, v in value.items()}


def _k8s_spec_summary(kind: str, spec: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
    if kind == "Pod":
        containers = spec.get("containers") or []
        return {
            "service_account": spec.get("serviceAccountName"),
            "host_network": bool(spec.get("hostNetwork")),
            "host_pid": bool(spec.get("hostPID")),
            "container_count": len(containers),
            "privileged_container_count": sum(
                1 for c in containers if isinstance(c, dict)
                and isinstance(c.get("securityContext"), dict)
                and c["securityContext"].get("privileged") is True
            ),
        }
    if kind == "Service":
        return {"type": spec.get("type"), "ports": [
            {"port": p.get("port"), "protocol": p.get("protocol")}
            for p in (spec.get("ports") or []) if isinstance(p, dict)
        ]}
    if kind in {"Role", "ClusterRole"}:
        return {"rule_count": len(spec.get("rules") or [])}
    return {"resource_version": (item.get("metadata") or {}).get("resourceVersion")}
