
**LLM Prompt Injection Firewall** is a hands-on cybersecurity engineering project built entirely with Python's standard library. It simulates how real-world Web Application Firewalls (WAFs) and enterprise AI security gateways protect Large Language Models from adversarial input and data exfiltration.

#### Core Architecture (3-Layer Defense-in-Depth)

* **Layer 1 — Input De-obfuscation & Signature Engine:** Normalizes incoming text using Unicode NFKC normalization, strips zero-width characters, collapses spaced/punctuated evasion tricks (e.g., `I.g.n.o.r.e`), decodes leetspeak and Base64 payloads, and evaluates inputs against regex-based WAF/IDS rules with Sigma-style exclusion filters to minimize false positives.
* **Layer 2 — Structural Nonce Isolation:** Wraps untrusted user input inside dynamically generated, per-request cryptographic boundary tags (via Python's `secrets` module) to enforce privilege separation between system instructions and user data.
* **Layer 3 — Output Guardrail / DLP:** Scans outbound model responses prior to display to catch and redact leaked tokens, internal markers, or credential patterns (e.g., API keys) even if a prompt bypasses Layer 1.

#### Security Telemetry & SOC Log Triage (`analyze_logs.py`)

* Emits structured **JSON Lines (`.jsonl`)** audit logs for every inspected prompt, suppressed allowlist match, and DLP redaction event.
* Includes **tamper & blind-spot auditing** that logs critical `firewall_state_change` events (mapped to **MITRE ATT&CK TA0112 / T1685**) and calculates exact unmonitored window durations whenever protection is toggled off.
* Features a standalone CLI triage dashboard that reports traffic block rates, top triggered rules, detected obfuscation techniques, and high-risk alerts.

---
