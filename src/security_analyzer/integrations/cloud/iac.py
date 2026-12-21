from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import yaml


_SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    ".terraform", "output", "dist", "build", "vendor", ".next",
}
_ALLOWED_SUFFIXES = {".tf", ".tfvars", ".yaml", ".yml", ".json", ".dockerfile"}
_SECRET_NAME = re.compile(r"(?:secret|password|passwd|token|api[_-]?key|access[_-]?key|private[_-]?key)", re.I)
_SENSITIVE_PORTS = {22, 2375, 2376, 3306, 5432, 6379, 9200, 27017, 3389}


def _finding(rule_id: str, title: str, severity: str, path: str, line: int,
             resource: str, detail: str, remediation: str) -> dict[str, Any]:
    material = f"{rule_id}|{path}|{line}|{resource}"
    return {
        "finding_id": "cloud_iac_" + hashlib.sha256(material.encode()).hexdigest()[:20],
        "title": title,
        "category": rule_id,
        "severity": severity,
        "verdict": "LIKELY",
        "confidence": 0.72,
        "asset_id": "iac_" + hashlib.sha256(path.encode()).hexdigest()[:16],
        "endpoint_id": "iac_" + hashlib.sha256(f"{path}:{resource}".encode()).hexdigest()[:16],
        "identity_id": "local_source",
        "description": detail[:1200],
        "remediation": remediation[:1000],
        "scanner_source": "cloud_iac_analyzer",
        "metadata": {
            "source_artifact": "analysis/cloud_assessment.json",
            "provider": "iac",
            "resource": resource[:256],
            "file_path": path[:512],
            "line": max(1, int(line)),
            "rule_id": rule_id,
            "verification_required": True,
        },
    }


def _line_for(text: str, pattern: str) -> int:
    match = re.search(pattern, text, re.I | re.M)
    return text.count("\n", 0, match.start()) + 1 if match else 1


def _walk_iac(root: Path, *, max_file_bytes: int):
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [
            name for name in dirs
            if name not in _SKIP_DIRS and not (Path(base) / name).is_symlink()
        ]
        for name in names:
            path = Path(base) / name
            if path.is_symlink() or not path.is_file():
                continue
            if path.suffix.lower() not in _ALLOWED_SUFFIXES and name.lower() != "dockerfile":
                continue
            try:
                if path.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            yield path


def analyze_iac(root: Path, *,
                max_file_bytes: int = 2 * 1024 * 1024) -> dict[str, Any]:
    """Read-only IaC analysis. Findings are hypotheses, never confirmed vulnerabilities."""
    root = root.resolve(strict=True)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("IaC root must be an existing non-symlink directory")
    findings: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    scanned = 0
    parse_errors: list[dict[str, str]] = []

    for path in _walk_iac(root, max_file_bytes=max_file_bytes):
        scanned += 1
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            parse_errors.append({"path": rel, "error": "unreadable_file"})
            continue
        suffix = path.suffix.lower()
        if suffix in {".yaml", ".yml"}:
            try:
                documents = list(yaml.safe_load_all(text))
            except yaml.YAMLError:
                parse_errors.append({"path": rel, "error": "yaml_parse_error"})
                continue
            for doc_index, doc in enumerate(documents):
                if isinstance(doc, dict):
                    _analyze_kubernetes_yaml(doc, rel, text, findings, assets, doc_index)
                    _analyze_compose(doc, rel, text, findings, assets)
        elif suffix == ".json":
            try:
                doc = json.loads(text)
            except json.JSONDecodeError:
                parse_errors.append({"path": rel, "error": "json_parse_error"})
                continue
            if isinstance(doc, dict):
                _analyze_kubernetes_yaml(doc, rel, text, findings, assets, 0)
                _analyze_compose(doc, rel, text, findings, assets)
        elif suffix in {".tf", ".tfvars"}:
            _analyze_terraform(text, rel, findings, assets)
        elif path.name.lower() == "dockerfile" or path.suffix.lower() == ".dockerfile":
            _analyze_dockerfile(text, rel, findings, assets)

    return {
        "files_scanned": scanned,
        "assets": assets,
        "findings": findings,
        "parse_errors": parse_errors,
        "truncated": False,
    }


def _analyze_dockerfile(text: str, path: str, findings: list, assets: list) -> None:
    instructions = []
    for number, line in enumerate(text.splitlines(), 1):
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        match = re.match(r"([A-Z]+)\s+(.*)", clean, re.I)
        if match:
            instructions.append((number, match.group(1).upper(), match.group(2).strip()))
    users = [v for _, op, v in instructions if op == "USER"]
    assets.append({"provider": "container", "resource_type": "dockerfile",
                   "resource_id": path, "source_file": path, "exposure_status": "LOCAL_CONFIG"})
    if not users:
        findings.append(_finding("dockerfile_user_unspecified", "Docker image does not declare a non-root USER",
            "MEDIUM", path, 1, "Dockerfile", "No USER instruction was found; the image may run as root.",
            "Create a dedicated unprivileged user and set USER to that account."))
    elif users[-1].split()[0] in {"0", "root"}:
        line = next(n for n, op, v in reversed(instructions) if op == "USER")
        findings.append(_finding("dockerfile_runs_as_root", "Docker image explicitly runs as root",
            "MEDIUM", path, line, "Dockerfile", "The final USER instruction selects root.",
            "Use a dedicated non-root user unless root is strictly required."))
    for number, op, value in instructions:
        if op in {"ENV", "ARG"}:
            key, separator, literal = value.partition("=")
            if not separator:
                parts = value.split(None, 1)
                key, literal = (parts + [""])[:2]
            if _SECRET_NAME.search(key) and literal.strip() and not literal.strip().startswith("${"):
                findings.append(_finding("dockerfile_hardcoded_secret", "Potential secret declared in Dockerfile",
                    "HIGH", path, number, "Dockerfile", "A secret-like ENV/ARG key has a literal value; the value is intentionally omitted.",
                    "Remove secrets from image build metadata and inject them through a managed secret mechanism."))
        if op == "ADD" and re.search(r"https?://", value, re.I):
            findings.append(_finding("dockerfile_remote_add", "Dockerfile ADD downloads remote content",
                "LOW", path, number, "Dockerfile", "ADD references a remote URL; fetched content is not pinned by digest.",
                "Download and verify artifacts in a controlled build stage, pinning cryptographic checksums."))
        if op == "EXPOSE":
            for token in value.split():
                try:
                    port = int(token.split("/")[0])
                except ValueError:
                    continue
                if port in _SENSITIVE_PORTS:
                    findings.append(_finding("dockerfile_sensitive_port_exposed", "Dockerfile exposes a sensitive service port",
                        "MEDIUM", path, number, "Dockerfile", f"EXPOSE declares TCP/UDP port {port}; this does not prove public reachability.",
                        "Avoid publishing administrative/data ports and restrict runtime network bindings."))


def _analyze_compose(doc: dict, path: str, text: str, findings: list, assets: list) -> None:
    services = doc.get("services")
    if not isinstance(services, dict):
        return
    for service_name, service in services.items():
        if not isinstance(service, dict):
            continue
        resource = f"compose:{service_name}"
        assets.append({"provider": "container", "resource_type": "compose_service",
                       "resource_id": resource, "source_file": path, "exposure_status": "LOCAL_CONFIG"})
        if service.get("privileged") is True:
            findings.append(_finding("compose_privileged_container", "Compose service runs privileged",
                "HIGH", path, _line_for(text, r"privileged\s*:\s*true"), resource,
                "The service enables privileged container mode.", "Remove privileged mode and grant only required capabilities."))
        if service.get("network_mode") == "host":
            findings.append(_finding("compose_host_network", "Compose service uses host networking",
                "MEDIUM", path, _line_for(text, r"network_mode\s*:\s*host"), resource,
                "The service shares the host network namespace.", "Use an isolated network and publish only required ports."))
        if service.get("pid") == "host":
            findings.append(_finding("compose_host_pid", "Compose service shares host PID namespace",
                "HIGH", path, _line_for(text, r"pid\s*:\s*host"), resource,
                "The service can observe host process namespace information.", "Remove host PID namespace sharing."))
        user = str(service.get("user") or "").strip()
        if user in {"0", "root", "0:0"}:
            findings.append(_finding("compose_runs_as_root", "Compose service runs as root",
                "MEDIUM", path, _line_for(text, r"user\s*:\s*['\"]?(?:0|root)"), resource,
                "The configured container user is root.", "Run the service as a dedicated non-root UID/GID."))
        caps = service.get("cap_add") or []
        if isinstance(caps, list) and any(str(x).upper() in {"SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE"} for x in caps):
            findings.append(_finding("compose_dangerous_capability", "Compose service adds a high-risk Linux capability",
                "HIGH", path, _line_for(text, r"cap_add"), resource,
                "The service adds SYS_ADMIN, SYS_MODULE or SYS_PTRACE.", "Drop all capabilities and add only narrowly justified capabilities."))
        volumes = service.get("volumes") or []
        for volume in volumes if isinstance(volumes, list) else []:
            value = str(volume)
            if any(token in value for token in ("/var/run/docker.sock", "/run/containerd/containerd.sock")):
                findings.append(_finding("compose_container_socket_mount", "Compose service mounts a container runtime socket",
                    "CRITICAL", path, _line_for(text, r"docker\.sock|containerd\.sock"), resource,
                    "A host container-runtime socket is mounted into the service.", "Remove the socket mount; use a narrowly scoped API proxy if required."))
        for published in service.get("ports") or []:
            host_ip, host_port = "", ""
            if isinstance(published, dict):
                host_ip = str(published.get("host_ip") or "")
                host_port = str(published.get("published") or "")
            elif isinstance(published, str):
                parts = published.split(":")
                if len(parts) >= 3:
                    host_ip, host_port = parts[-3], parts[-2]
                elif len(parts) == 2:
                    host_port = parts[0]
            try:
                port_number = int(host_port.split("-")[0])
            except (TypeError, ValueError):
                continue
            if port_number in _SENSITIVE_PORTS and host_ip in {"", "0.0.0.0", "::"}:
                findings.append(_finding("compose_sensitive_port_published", "Compose publishes a sensitive port on all host interfaces",
                    "HIGH", path, _line_for(text, re.escape(str(published))), resource,
                    f"A sensitive port ({port_number}) is published without a restrictive host IP.",
                    "Bind administrative/data ports to a private interface or remove public port publishing."))

        env = service.get("environment") or {}
        pairs = env.items() if isinstance(env, dict) else (
            (str(x).split("=", 1)[0], str(x).split("=", 1)[1] if "=" in str(x) else "")
            for x in env if isinstance(x, str)
        ) if isinstance(env, list) else []
        for key, value in pairs:
            if _SECRET_NAME.search(str(key)) and str(value).strip() and not str(value).strip().startswith("${"):
                findings.append(_finding("compose_hardcoded_secret", "Compose service contains a literal secret-like environment value",
                    "HIGH", path, _line_for(text, re.escape(str(key))), resource,
                    f"Environment key {str(key)[:100]} has a literal value; the value is omitted.",
                    "Use an external secret manager or runtime secret injection."))


def _analyze_kubernetes_yaml(doc: dict, path: str, text: str, findings: list,
                             assets: list, doc_index: int) -> None:
    kind = str(doc.get("kind") or "")
    metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = str(metadata.get("name") or f"document-{doc_index}")
    namespace = str(metadata.get("namespace") or "default")
    if not kind:
        return
    resource = f"k8s:{namespace}:{kind}:{name}"
    assets.append({"provider": "kubernetes", "resource_type": kind.lower(),
                   "resource_id": resource, "namespace": namespace,
                   "source_file": path, "exposure_status": "LOCAL_CONFIG"})
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    pod_spec = spec.get("template", {}).get("spec", {}) if isinstance(spec.get("template"), dict) else spec
    if not isinstance(pod_spec, dict):
        pod_spec = {}
    pod_security = pod_spec.get("securityContext") if isinstance(pod_spec.get("securityContext"), dict) else {}
    if pod_spec.get("hostNetwork") is True or pod_spec.get("hostPID") is True or pod_spec.get("hostIPC") is True:
        findings.append(_finding("k8s_host_namespace", "Kubernetes workload shares a host namespace",
            "HIGH", path, _line_for(text, r"host(?:Network|PID|IPC)"), resource,
            "hostNetwork, hostPID or hostIPC is enabled.", "Disable host namespace sharing unless explicitly required and approved."))
    containers = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        value = pod_spec.get(key)
        if isinstance(value, list):
            containers.extend(value)
    for container in containers:
        if not isinstance(container, dict):
            continue
        cname = str(container.get("name") or "container")
        csec = container.get("securityContext") if isinstance(container.get("securityContext"), dict) else {}
        if csec.get("privileged") is True:
            findings.append(_finding("k8s_privileged_container", "Kubernetes container is privileged",
                "CRITICAL", path, _line_for(text, r"privileged\s*:\s*true"), f"{resource}:{cname}",
                "securityContext.privileged is true.", "Remove privileged mode and use narrowly scoped capabilities."))
        if csec.get("allowPrivilegeEscalation") is True:
            findings.append(_finding("k8s_privilege_escalation_allowed", "Kubernetes container allows privilege escalation",
                "HIGH", path, _line_for(text, r"allowPrivilegeEscalation\s*:\s*true"), f"{resource}:{cname}",
                "allowPrivilegeEscalation is explicitly enabled.", "Set allowPrivilegeEscalation: false."))
        if csec.get("runAsUser") == 0 or (csec.get("runAsNonRoot") is False):
            findings.append(_finding("k8s_container_root", "Kubernetes container may run as root",
                "MEDIUM", path, _line_for(text, r"runAsUser\s*:\s*0|runAsNonRoot\s*:\s*false"), f"{resource}:{cname}",
                "Container security context permits UID 0.", "Set runAsNonRoot: true and a non-zero runAsUser."))
        caps = csec.get("capabilities") if isinstance(csec.get("capabilities"), dict) else {}
        added = caps.get("add") or []
        if isinstance(added, list) and any(str(x).upper() in {"SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE"} for x in added):
            findings.append(_finding("k8s_dangerous_capability", "Kubernetes container adds a high-risk capability",
                "HIGH", path, _line_for(text, r"capabilities\s*:"), f"{resource}:{cname}",
                "Container adds SYS_ADMIN, SYS_MODULE or SYS_PTRACE.", "Drop all capabilities and add only the minimum required."))
        image = str(container.get("image") or "")
        if image.endswith(":latest") or (image and ":" not in image.rsplit("/", 1)[-1] and "@sha256:" not in image):
            findings.append(_finding("k8s_mutable_image_tag", "Kubernetes image is not pinned to an immutable digest",
                "LOW", path, _line_for(text, re.escape(image)) if image else 1, f"{resource}:{cname}",
                f"Image reference {image[:180]} is tag-mutable or implicit latest.", "Pin production images by digest and verify signatures."))
        mounts = container.get("volumeMounts") or []
        for mount in mounts if isinstance(mounts, list) else []:
            if isinstance(mount, dict) and str(mount.get("mountPath", "")).startswith(("/host", "/var/run")):
                findings.append(_finding("k8s_sensitive_host_mount", "Kubernetes container mounts a sensitive host path",
                    "HIGH", path, _line_for(text, r"mountPath"), f"{resource}:{cname}",
                    "A container mounts a host path under /host or /var/run; inspect the matching volume definition.",
                    "Remove hostPath mounts or constrain them to a read-only, non-sensitive path."))
    if pod_spec.get("automountServiceAccountToken") is True:
        findings.append(_finding("k8s_service_account_token_automount", "Kubernetes workload explicitly automounts service-account tokens",
            "LOW", path, _line_for(text, r"automountServiceAccountToken\s*:\s*true"), resource,
            "Service-account credentials are mounted into the workload.", "Disable token automount where the workload does not call the Kubernetes API."))
    for container in containers:
        if not isinstance(container, dict):
            continue
        sec = container.get("securityContext") if isinstance(container.get("securityContext"), dict) else {}
        if sec.get("readOnlyRootFilesystem") is not True:
            findings.append(_finding("k8s_root_filesystem_writable", "Kubernetes container does not enforce a read-only root filesystem",
                "LOW", path, _line_for(text, r"readOnlyRootFilesystem"), f"{resource}:{container.get('name', 'container')}",
                "The container security context does not set readOnlyRootFilesystem=true.",
                "Set readOnlyRootFilesystem: true and provide explicit writable volumes where required."))
        for env_item in container.get("env") or []:
            if isinstance(env_item, dict) and _SECRET_NAME.search(str(env_item.get("name") or "")):
                value = env_item.get("value")
                if isinstance(value, str) and value.strip() and not value.strip().startswith("$("):
                    findings.append(_finding("k8s_hardcoded_env_secret", "Kubernetes manifest contains a literal secret-like environment value",
                        "HIGH", path, _line_for(text, re.escape(str(env_item.get("name")))), resource,
                        f"Environment variable {str(env_item.get('name'))[:100]} has a literal value; value omitted.",
                        "Reference a Kubernetes Secret or external secret provider rather than embedding the value."))
    volumes = pod_spec.get("volumes") or []
    for volume in volumes if isinstance(volumes, list) else []:
        if isinstance(volume, dict) and isinstance(volume.get("hostPath"), dict):
            host_path = str(volume["hostPath"].get("path") or "")
            if host_path in {"/", "/var/run", "/var/run/docker.sock", "/etc"}:
                findings.append(_finding("k8s_dangerous_hostpath", "Kubernetes workload mounts a sensitive host path",
                    "CRITICAL" if "docker.sock" in host_path or host_path == "/" else "HIGH",
                    path, _line_for(text, re.escape(host_path)), resource,
                    f"hostPath mounts {host_path}; no host file content is read.",
                    "Remove hostPath access or use a narrowly scoped read-only mount."))
    if kind == "Service" and spec.get("type") == "LoadBalancer":
        findings.append(_finding("k8s_public_load_balancer", "Kubernetes Service requests a LoadBalancer",
            "MEDIUM", path, _line_for(text, r"type\s*:\s*LoadBalancer"), resource,
            "A LoadBalancer service may create an externally reachable endpoint; actual exposure depends on cloud/network configuration.",
            "Restrict ingress sources and confirm whether public exposure is required."))
    if kind == "ConfigMap":
        data = doc.get("data") if isinstance(doc.get("data"), dict) else {}
        for key, value in data.items():
            if _SECRET_NAME.search(str(key)) and str(value).strip():
                findings.append(_finding("k8s_configmap_secret_material", "ConfigMap contains a secret-like key",
                    "HIGH", path, _line_for(text, re.escape(str(key))), resource,
                    f"ConfigMap key {str(key)[:100]} resembles a secret; value is omitted.",
                    "Move credentials to Kubernetes Secrets backed by encryption and external secret management."))
    if kind == "NetworkPolicy":
        assets[-1]["network_policy"] = True


def _analyze_terraform(text: str, path: str, findings: list, assets: list) -> None:
    # Conservative lexical checks: no Terraform execution, provider initialization or state access.
    for match in re.finditer(r'(?m)^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', text):
        resource_type, name = match.group(1), match.group(2)
        start = match.end()
        depth, quote, escaped, end = 1, False, False, len(text)
        for index in range(start, len(text)):
            char = text[index]
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quote = False
                continue
            if char == '"':
                quote = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    end = index
                    break
        body = text[start:end]
        line = text.count("\n", 0, match.start()) + 1
        resource = f"{resource_type}.{name}"
        for secret_match in re.finditer(r"(?im)^\\s*([A-Za-z0-9_-]*(?:password|secret|token|access_key|private_key)[A-Za-z0-9_-]*)\\s*=\\s*[\"']([^\"']+)[\"']", body):
            literal = secret_match.group(2).strip()
            if literal and not literal.startswith(("${", "var.", "data.")):
                secret_line = text.count("\\n", 0, start + secret_match.start()) + 1
                findings.append(_finding("tf_hardcoded_secret", "Terraform resource contains a literal secret-like value",
                    "HIGH", path, secret_line, resource,
                    f"Attribute {secret_match.group(1)[:100]} has a literal value; value omitted.",
                    "Move credentials to a managed secret store and avoid committing secret material in Terraform files."))
        assets.append({"provider": _provider_for_tf(resource_type), "resource_type": resource_type,
                       "resource_id": resource, "source_file": path, "exposure_status": "LOCAL_CONFIG"})
        if resource_type == "aws_s3_bucket" and re.search(r"acl\s*=\s*['\"]public-read(?:-write)?['\"]", body, re.I):
            findings.append(_finding("tf_aws_s3_public_acl", "Terraform configures a public S3 bucket ACL",
                "HIGH", path, line, resource, "S3 bucket ACL is configured as public-read/public-read-write.",
                "Remove public ACLs and enable S3 Block Public Access."))
        if resource_type == "aws_iam_policy" and re.search(r"['\"]Action['\"]\s*:\s*['\"]\*['\"]", body) and re.search(r"['\"]Resource['\"]\s*:\s*['\"]\*['\"]", body):
            findings.append(_finding("tf_aws_iam_wildcard_policy", "Terraform IAM policy grants wildcard actions on all resources",
                "HIGH", path, line, resource, "Policy document contains Action '*' and Resource '*'.",
                "Replace wildcard permissions with least-privilege actions and resource ARNs."))
        if resource_type == "aws_security_group" and re.search(r"cidr_blocks\s*=\s*\[\s*['\"]0\.0\.0\.0/0['\"]", body):
            ports = [int(x) for x in re.findall(r"(?:from_port|to_port)\s*=\s*(\d+)", body)]
            if any(port in _SENSITIVE_PORTS for port in ports):
                findings.append(_finding("tf_aws_security_group_open_admin", "Terraform opens a sensitive AWS security-group port to the internet",
                    "HIGH", path, line, resource, "Ingress includes 0.0.0.0/0 and a sensitive management/data port.",
                    "Restrict source CIDRs and use private connectivity for management/data services."))
        if resource_type == "aws_instance" and re.search(r"associate_public_ip_address\s*=\s*true", body, re.I):
            findings.append(_finding("tf_aws_instance_public_ip", "Terraform assigns a public IP to an EC2 instance",
                "MEDIUM", path, line, resource, "associate_public_ip_address is true; this alone does not prove an exposed service.",
                "Prefer private subnets and controlled ingress through approved gateways."))
        if resource_type == "aws_instance" and re.search(r"http_tokens\s*=\s*['\"]optional['\"]", body, re.I):
            findings.append(_finding("tf_aws_imdsv2_optional", "Terraform does not require IMDSv2 for EC2",
                "MEDIUM", path, line, resource, "Metadata options set http_tokens to optional.",
                "Set http_tokens = required and review metadata hop limit."))
        if resource_type == "azurerm_storage_account" and re.search(r"allow_nested_items_to_be_public\s*=\s*true", body, re.I):
            findings.append(_finding("tf_azure_storage_public", "Terraform permits public Azure Storage containers",
                "HIGH", path, line, resource, "allow_nested_items_to_be_public is true.",
                "Disable public nested items and explicitly authorize storage access."))
        if resource_type == "google_storage_bucket" and re.search(r"uniform_bucket_level_access\s*=\s*false", body, re.I):
            findings.append(_finding("tf_gcp_bucket_acl_enabled", "Terraform disables uniform bucket-level access",
                "MEDIUM", path, line, resource, "Legacy object ACLs may create access paths outside bucket IAM.",
                "Enable uniform_bucket_level_access and enforce public access prevention."))
        if resource_type == "google_project_iam_member" and re.search(r"role\s*=\s*['\"]roles/(?:owner|editor)['\"]", body, re.I):
            findings.append(_finding("tf_gcp_primitive_role", "Terraform assigns a broad GCP primitive role",
                "HIGH", path, line, resource, "Project IAM member receives roles/owner or roles/editor.",
                "Replace primitive roles with narrowly scoped predefined/custom roles."))
        if resource_type == "azurerm_network_security_group" and re.search(r"(?:source_address_prefix|source_address_prefixes)\s*=\s*['\"](?:\*|Internet|0\.0\.0\.0/0)['\"]", body, re.I):
            findings.append(_finding("tf_azure_nsg_global_source", "Terraform NSG rule permits a global source",
                "MEDIUM", path, line, resource, "An NSG rule uses '*' / Internet / 0.0.0.0/0 as source.",
                "Restrict the source address range and validate destination ports/protocols."))
        if resource_type == "azurerm_network_security_rule":
            source = re.search(r"source_address_prefix\s*=\s*['\"](?:\*|Internet|0\.0\.0\.0/0)['\"]", body, re.I)
            ports = re.findall(r"destination_port_range\s*=\s*['\"]([^'\"]+)['\"]", body, re.I)
            if source and any(port in {"22", "3389", "3306", "5432", "6379", "9200", "*"} for port in ports):
                findings.append(_finding("tf_azure_nsg_sensitive_port_public", "Terraform NSG rule exposes a sensitive port",
                    "HIGH", path, line, resource, "An NSG rule permits a global source to a sensitive destination port.",
                    "Restrict source CIDRs and destination ports to approved network paths."))
        if resource_type == "google_compute_firewall":
            source = re.search(r"source_ranges\s*=\s*\[\s*['\"](?:0\.0\.0\.0/0|::/0)['\"]", body, re.I)
            ports = re.findall(r"ports\s*=\s*\[([^]]+)\]", body, re.I)
            port_values = {int(x) for value in ports for x in re.findall(r"\b\d+\b", value)}
            if source and port_values.intersection(_SENSITIVE_PORTS):
                findings.append(_finding("tf_gcp_firewall_sensitive_port_public", "Terraform GCP firewall exposes a sensitive port",
                    "HIGH", path, line, resource, "A firewall rule permits a global source range to a sensitive port.",
                    "Restrict source ranges and ports to approved network segments."))
        if resource_type == "aws_cloudtrail" and re.search(r"is_multi_region_trail\s*=\s*false", body, re.I):
            findings.append(_finding("tf_aws_cloudtrail_single_region", "Terraform CloudTrail trail is not multi-region",
                "MEDIUM", path, line, resource, "is_multi_region_trail is false.",
                "Use an organization-managed multi-region trail with protected log delivery."))

def _provider_for_tf(resource_type: str) -> str:
    if resource_type.startswith("aws_"):
        return "aws"
    if resource_type.startswith("azurerm_"):
        return "azure"
    if resource_type.startswith("google_"):
        return "gcp"
    return "terraform"
