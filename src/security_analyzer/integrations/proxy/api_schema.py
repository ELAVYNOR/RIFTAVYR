"""Bounded OpenAPI request-template generation; templates are never sent automatically."""
from __future__ import annotations

import copy
from typing import Any
from urllib.parse import urljoin, urlsplit

from security_analyzer.integrations.proxy.http_models import HTTPRequest

_ALLOWED_METHODS = {"get", "head", "options", "post", "put", "patch", "delete"}
_SENSITIVE = ("password", "secret", "token", "key", "cookie", "auth", "session", "otp")


def _placeholder(name: str, schema: dict[str, Any] | None = None) -> Any:
    schema = schema or {}
    if any(token in name.lower() for token in _SENSITIVE):
        return "[REDACTED_INPUT_REQUIRED]"
    kind = schema.get("type")
    if kind == "integer":
        return 1
    if kind == "number":
        return 1.0
    if kind == "boolean":
        return False
    if kind == "array":
        return []
    if kind == "object":
        return {}
    return f"<{name}>"


class OpenAPIRequestPlanner:
    def __init__(self, *, max_operations: int = 500, max_parameters: int = 100) -> None:
        self.max_operations = max_operations
        self.max_parameters = max_parameters

    def build_templates(self, schema: dict[str, Any], base_url: str) -> list[dict[str, Any]]:
        if not isinstance(schema, dict) or not isinstance(schema.get("paths"), dict):
            raise ValueError("Expected an OpenAPI/Swagger document with a paths object")
        base = urlsplit(base_url)
        if base.scheme not in {"http", "https"} or not base.hostname or base.username or base.password:
            raise ValueError("base_url must be an absolute HTTP(S) origin")
        output = []
        for path, path_item in list(schema["paths"].items())[:self.max_operations]:
            if not isinstance(path, str) or not path.startswith("/") or not isinstance(path_item, dict):
                continue
            for method, operation in path_item.items():
                method = str(method).lower()
                if method not in _ALLOWED_METHODS or not isinstance(operation, dict):
                    continue
                parameters = []
                merged = list(path_item.get("parameters", [])) + list(operation.get("parameters", []))
                if len(merged) > self.max_parameters:
                    merged = merged[:self.max_parameters]
                query = {}
                headers = {}
                for parameter in merged:
                    if not isinstance(parameter, dict):
                        continue
                    name = str(parameter.get("name") or "")[:128]
                    location = parameter.get("in")
                    if not name:
                        continue
                    value = _placeholder(name, parameter.get("schema"))
                    parameters.append({"name": name, "in": location, "required": bool(parameter.get("required"))})
                    if location == "query":
                        query[name] = value
                    elif location == "header" and name.lower() not in {"host", "authorization", "cookie"}:
                        headers[name] = str(value)
                rendered_path = path
                for parameter in merged:
                    if isinstance(parameter, dict) and parameter.get("in") == "path":
                        name = str(parameter.get("name") or "")
                        if name:
                            rendered_path = rendered_path.replace("{" + name + "}", str(_placeholder(name, parameter.get("schema"))))
                url = urljoin(base_url.rstrip("/") + "/", rendered_path.lstrip("/"))
                parsed = urlsplit(url)
                if (parsed.scheme, parsed.hostname, parsed.port) != (
                    base.scheme, base.hostname, base.port
                ):
                    continue
                if query:
                    from urllib.parse import urlencode, urlunsplit
                    url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""))
                body = b""
                request_body = operation.get("requestBody")
                if isinstance(request_body, dict):
                    content = request_body.get("content", {})
                    json_schema = content.get("application/json", {}).get("schema", {}) if isinstance(content, dict) else {}
                    if isinstance(json_schema, dict):
                        props = json_schema.get("properties", {})
                        if isinstance(props, dict):
                            body = __import__("json").dumps({
                                key: _placeholder(str(key), value if isinstance(value, dict) else {})
                                for key, value in list(props.items())[:self.max_parameters]
                            }).encode()
                            headers.setdefault("Content-Type", "application/json")
                request = HTTPRequest(
                    method=method.upper(), url=url, headers=headers, body=body,
                    source="openapi_template",
                )
                output.append({
                    "operation_id": str(operation.get("operationId") or "")[:128] or None,
                    "summary": str(operation.get("summary") or "")[:256],
                    "request": request.to_dict(),
                    "parameters": parameters,
                    "required_approval": method not in {"get", "head", "options"},
                    "sent": False,
                })
                if len(output) >= self.max_operations:
                    return output
        return output
