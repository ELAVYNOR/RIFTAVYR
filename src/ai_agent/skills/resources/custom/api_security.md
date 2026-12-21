# API security assessment

Use RIFTAVYR's existing API inventory and evidence pipeline. Prioritize object-level authorization, function-level authorization, mass assignment, input validation, pagination, rate limiting, and inconsistent authentication between API versions.

Every test must use an explicitly authorized target and the active RIFTAVYR scope. Prefer non-destructive differential checks. Record reproducible request/response references in the existing evidence store; do not treat agent notes or scanner output as confirmed evidence.
