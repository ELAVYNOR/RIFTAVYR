from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

# Match action words as complete path/label tokens. This avoids treating
# unrelated words such as "repayment-history" as destructive actions.
_TOKEN_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)
_DESTRUCTIVE_SINGLE_TOKENS = frozenset({
    "logout", "signout", "delete", "remove", "destroy", "drop", "purge",
    "pay", "payment", "charge", "refund", "checkout", "purchase", "transfer",
    "withdraw", "settle", "cancel", "unsubscribe", "submit", "deactivate",
    "approve", "revoke", "invite",
})
_DESTRUCTIVE_SEQUENCES = (
    ("log", "out"),
    ("sign", "out"),
    ("reset", "password"),
    ("confirm", "payment"),
    ("payment", "refund"),
    ("transfer", "funds"),
    ("purge", "records"),
    ("change", "password"),
    ("send", "money"),
)
_SAFE_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# Compatibility for legacy consumers; new discovery paths should call
# is_destructive_request() so URL decoding and method checks are consistent.
DESTRUCTIVE_PATH_RE = re.compile(
    r"(?i)(?:^|[/_-])(?:logout|signout|delete|remove|destroy|drop|pay|checkout|"
    r"purchase|transfer|refund|purge|charge|settle|withdraw|payment|cancel|unsubscribe|submit|confirm[-_]?payment|"
    r"deactivate|approve|revoke|invite|reset[-_]?password)(?:$|[/_-])"
)

# Exact, bounded GraphQL read-only request bodies used by GraphQlAnalyzer.
# The transport permits only these fixed introspection operations as POSTs in
# active/safe mode; arbitrary GraphQL POST bodies remain state-changing by default.
GRAPHQL_TYPENAME_QUERY = {"query": "{__typename}"}
GRAPHQL_BOUNDED_INTROSPECTION_QUERY = {
    "query": """
    query BoundedIntrospection {
      __schema {
        queryType { name }
        mutationType { name }
        types {
          name
          kind
          fields {
            name
            args {
              name
              defaultValue
              type {
                kind
                name
                ofType { kind name ofType { kind name ofType { kind name } } }
              }
            }
            type {
              kind
              name
              ofType { kind name ofType { kind name ofType { kind name } } }
            }
          }
        }
      }
    }
    """
}


def is_readonly_graphql_introspection(url: str, method: str, json_body: object) -> bool:
    """Recognize only RIFTAVYR's exact, fixed GraphQL introspection POST bodies."""
    if str(method or "").strip().upper() != "POST" or not isinstance(json_body, dict):
        return False
    try:
        parsed = urlsplit(str(url or ""))
    except ValueError:
        return False
    path_segments = {part.lower() for part in (parsed.path or "").split("/") if part}
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname or parsed.username or parsed.password
        or parsed.query or parsed.fragment or "graphql" not in path_segments
    ):
        return False
    return json_body == GRAPHQL_TYPENAME_QUERY or json_body == GRAPHQL_BOUNDED_INTROSPECTION_QUERY




def _decoded_path(url: str) -> str:
    """Return a normalized, repeatedly decoded URL path for policy matching."""
    try:
        path = urlsplit(str(url or "").strip()).path or "/"
    except ValueError:
        return "/"
    for _ in range(3):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    return path.replace("\\\\", "/")


def _contains_action(value: str) -> bool:
    tokens = [token.lower() for token in _TOKEN_RE.findall(value or "")]
    if any(token in _DESTRUCTIVE_SINGLE_TOKENS for token in tokens):
        return True
    return any(
        any(tuple(tokens[index:index + len(sequence)]) == sequence
            for index in range(len(tokens) - len(sequence) + 1))
        for sequence in _DESTRUCTIVE_SEQUENCES
    )


def is_destructive_request(
    url: str,
    method: str = "GET",
    label_hint: str = "",
) -> bool:
    """Fail closed for non-read methods and known state-changing URL actions.

    This is a conservative discovery policy, not an authorization control.
    Actual requests must still pass ScopeEngine and the egress boundary.
    """
    normalized_method = str(method or "GET").strip().upper()
    if normalized_method not in _SAFE_READ_METHODS:
        return True
    return _contains_action(_decoded_path(url)) or _contains_action(label_hint)


def is_safe_read_method(method: str) -> bool:
    return str(method or "").strip().upper() in _SAFE_READ_METHODS



def is_static_script_asset(url: str) -> bool:
    """Return True only for an ordinary HTTP(S) JavaScript asset URL.

    This narrow classification is used by the passive JS bundle collector.
    It does not authorize arbitrary API routes or non-GET methods.
    """
    try:
        parsed = urlsplit(str(url or "").strip())
        return (
            parsed.scheme.lower() in {"http", "https"}
            and bool(parsed.hostname)
            and not parsed.username
            and not parsed.password
            and parsed.path.lower().endswith((".js", ".mjs"))
        )
    except (TypeError, ValueError):
        return False
