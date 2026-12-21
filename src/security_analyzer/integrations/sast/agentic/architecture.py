from __future__ import annotations

from typing import Any

FRONTEND = {"react": "react", "vue": "vue", "angular": "angular", "svelte": "svelte"}
DB_LAYERS = {"sqlalchemy", "psycopg2", "pymysql", "sqlite3", "pymongo", "django", "mysql", "pg", "mongoose", "sequelize", "knex"}
EXTERNAL = {"requests", "httpx", "urllib", "boto3", "axios", "node-fetch", "aiohttp", "stripe", "twilio"}
FRAMEWORK_IMPORTS = {"flask": "flask", "fastapi": "fastapi", "django": "django", "sqlalchemy": "sqlalchemy",
                     "requests": "requests", "httpx": "httpx", "jwt": "pyjwt", "celery": "celery"}


def build_architecture(inventory: dict[str, Any], analyses: dict[str, dict[str, Any]]) -> dict[str, Any]:
    imports = sorted({i for a in analyses.values() for i in a.get("imports", [])})
    frameworks = sorted(set(inventory["frameworks_from_manifests"]) |
                        {v for k, v in FRAMEWORK_IMPORTS.items() if k in imports and v in ("flask", "fastapi", "django", "sqlalchemy")})
    models = sorted({(rel, m) for rel, a in analyses.items() for m in a.get("models", [])})
    routes = [r for a in analyses.values() for r in a.get("routes", [])]
    auth_files = sorted({r["file"] for r in routes if r["auth_required"]})
    markers = sorted({str(m) for r in routes for m in (r.get("auth_markers") or [])})
    return {
        "frontend_frameworks": sorted({v for k, v in FRONTEND.items() if k in inventory["frameworks_from_manifests"] or k in imports}),
        "middleware": markers,
        "authorization_files": sorted({r["file"] for r in routes if r["authz_checked"]}),
        "database_layers": sorted(set(imports) & DB_LAYERS),
        "external_services": sorted(set(imports) & EXTERNAL),
        "unsupported_files": inventory.get("skipped", []),
        "languages": inventory["languages"], "frameworks": frameworks, "package_managers": inventory["package_managers"],
        "entry_points": sorted({f"{r['file']}:{r['line']}" for r in routes}),
        "database_models": [{"file": f, "model": m} for f, m in models],
        "auth_controls": {"authenticated_routes": sum(1 for r in routes if r["auth_required"]),
                          "unauthenticated_routes": sum(1 for r in routes if not r["auth_required"]),
                          "authorization_checked_routes": sum(1 for r in routes if r["authz_checked"]),
                          "files_with_auth": auth_files},
        "external_imports": imports,
    }
