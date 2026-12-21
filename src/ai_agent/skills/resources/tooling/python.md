---
name: python
description: Run Python through the SDK sandbox shell. Network requests use the configured Burp proxy listener and Quiver egress policy.
---

Use Python for bounded local analysis and scripts. The sandbox routes HTTP and HTTPS through the configured Burp listener; Burp must upstream to Quiver's scope-enforcing egress proxy. Quiver's host-side tools read captured request history through the optional authenticated bridge.

Do not import an imagined `burp_api` SDK from sandbox Python. Use the registered proxy tools (`list_requests`, `view_request`, `repeat_request`, `list_sitemap`) for captured traffic. Replays are approval-gated and scope-checked by Quiver.

Keep scripts and generated files under `/workspace`. Network clients must use the provided proxy environment; do not unset it or attempt direct network access.
