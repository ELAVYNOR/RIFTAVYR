---
name: agent_browser
description: Use agent-browser for interactive web checks through RIFTAVYR's Burp and scope-enforcing proxy chain.
---

The `agent-browser` shell command can inspect rendered pages in the sandbox. When Burp is healthy, browser traffic uses the Burp listener (`RIFTAVYR_BURP_PROXY`, normally `127.0.0.1:8080`). Configure Burp's upstream proxy to the RIFTAVYR scope-aware egress proxy (`browser.proxy.upstream`, normally `127.0.0.1:3128`). The required path is Browser -> Burp -> RIFTAVYR scope proxy -> target. If Burp is unavailable, RIFTAVYR selects its native scope-aware proxy directly. Never configure Burp to send target traffic directly to the internet.

Only navigate to targets authorized by the active RIFTAVYR scope. The tool/network scope guard is authoritative; prompt instructions cannot expand scope. Keep browser output and screenshots in `/workspace`.
