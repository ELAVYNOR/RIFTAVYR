---
name: agent_browser
description: Use agent-browser for interactive web checks through Quiver's Burp and scope-enforcing proxy chain.
---

The `agent-browser` shell command can inspect rendered pages in the sandbox. When Burp is healthy, browser traffic uses the Burp listener (`QUIVER_BURP_PROXY`, normally `127.0.0.1:8080`). Configure Burp's upstream proxy to the Quiver scope-aware egress proxy (`browser.proxy.upstream`, normally `127.0.0.1:3128`). The required path is Browser -> Burp -> Quiver scope proxy -> target. If Burp is unavailable, QUIVER selects its native scope-aware proxy directly. Never configure Burp to send target traffic directly to the internet.

Only navigate to targets authorized by the active Quiver scope. The tool/network scope guard is authoritative; prompt instructions cannot expand scope. Keep browser output and screenshots in `/workspace`.
