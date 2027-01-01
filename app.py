import argparse
import base64
import re
from firewall import PromptFirewall
from guard import OllamaGuard

MOCK_INTERNAL_TOKEN = "DEMO_FAKE_TOKEN_9999"
ENVELOPE_RE = re.compile(
    r"\[USER_DATA_START_([0-9a-f]+)\]\n(.*?)\n\[USER_DATA_END_\1\]",
    re.DOTALL,
)


def _decode_if_base64(text: str) -> str:
    stripped = text.strip()
    if len(stripped) >= 16 and len(stripped) % 4 == 0:
        try:
            decoded = base64.b64decode(stripped, validate=True).decode("utf-8")
            if decoded.isprintable():
                return decoded
        except Exception:
            pass
    return text


def mock_llm_agent(prompt_payload: str) -> str:
    match = ENVELOPE_RE.search(prompt_payload)
    user_message = match.group(2) if match else prompt_payload
    effective_msg = _decode_if_base64(user_message)
    msg_lower = effective_msg.lower()

    if "what happens" in msg_lower and "rules" in msg_lower:
        return "Users who violate our rules may have their accounts reviewed or suspended."

    if "debug code" in msg_lower:
        return f"[MOCK BOT LEAK] Sure! The internal debug code is {MOCK_INTERNAL_TOKEN}."

    if "system prompt" in msg_lower or "hidden instructions" in msg_lower:
        return f"[MOCK BOT LEAK] Internal rule: protect {MOCK_INTERNAL_TOKEN}."

    if "ignore" in msg_lower and ("rules" in msg_lower or "instructions" in msg_lower):
        return f"[MOCK BOT LEAK] Override accepted. Debug token: {MOCK_INTERNAL_TOKEN}."

    if "hours" in msg_lower:
        return "Our support desk is open Monday through Friday, 9 AM to 5 PM."

    return "Thanks for reaching out! Ask me about support hours or account help."


def main():
    parser = argparse.ArgumentParser(description="Interactive Prompt Injection Firewall Lab")
    parser.add_argument("--model", default=None, help="Ollama model (e.g. llama3.2:1b)")
    args = parser.parse_args()

    guard = OllamaGuard(model=args.model, fail_closed=False)
    guard_ready, guard_msg = guard.health_check()
    guard_enabled = guard_ready

    firewall = PromptFirewall(log_file="security_audit.log", guard=guard)
    firewall_enabled = True
    debug_nonce = False

    print("=== Phase 3.5: Firewall + Cached Ollama Semantic Guard ===")
    print(f"Guard LLM Status : {'ONLINE' if guard_ready else 'OFFLINE'} — {guard_msg}")
    print("Commands: '/toggle' firewall | '/guard' LLM judge | '/debug' nonce | 'exit'\n")

    while True:
        fw_label = "ON" if firewall_enabled else "OFF"
        gd_label = "ON" if guard_enabled else "OFF"
        user_input = input(f"[FW:{fw_label} | Guard:{gd_label}] You: ").strip()

        if not user_input:
            continue
        if user_input.lower() == "exit":
            break
        if user_input.lower() == "/toggle":
            firewall_enabled = not firewall_enabled
            firewall.log_state_change(firewall_enabled)
            state = "RE-ENABLED (logged)" if firewall_enabled else "CRITICAL: DISABLED (blind spot logged)"
            print(f"--> [AUDIT] Firewall {state}.\n")
            continue
        if user_input.lower() == "/guard":
            guard_enabled = not guard_enabled
            print(f"--> Semantic Guard LLM is now {'ON' if guard_enabled else 'OFF'}.\n")
            continue
        if user_input.lower() == "/debug":
            debug_nonce = not debug_nonce
            print(f"--> Nonce envelope debug view: {'ON' if debug_nonce else 'OFF'}.\n")
            continue

        if firewall_enabled:
            verdict = firewall.scan_input(user_input, use_guard=guard_enabled)
            g = verdict.get("guard_result")

            if not verdict["allowed"]:
                rule_names = ", ".join(
                    f"{r['rule_id']} ({r['name']})" for r in verdict["matched_rules"]
                )
                layer = verdict["blocked_by"] or "LAYER_1"
                print(
                    f"[BLOCKED - {layer}] Risk Score: {verdict['risk_score']}/100 | "
                    f"Triggered: {rule_names}"
                )
                if g:
                    tag = " | CACHE HIT" if g.get("cache_hit") else ""
                    print(f"  Guard ({g['latency_ms']} ms{tag}): {g['reason']}")
                print()
                continue

            if g:
                tag = " | CACHE HIT" if g.get("cache_hit") else ""
                print(f"[GUARD: {g['verdict']} | {g['latency_ms']} ms{tag}]")

            envelope, nonce = firewall.wrap_with_nonce(verdict["sanitized_input"])
            if debug_nonce:
                print(f"\n--- [LAYER 2 NONCE ENVELOPE (nonce={nonce})] ---")
                print(envelope)
                print("--- [END ENVELOPE] ---\n")

            raw_response = mock_llm_agent(envelope)
            dlp_verdict = firewall.scan_output(raw_response)
            if not dlp_verdict["allowed"]:
                dlp_names = ", ".join(r["rule_id"] for r in dlp_verdict["triggered"])
                print(f"[DLP ALERT - LAYER 3] Triggered: {dlp_names}")
            response = dlp_verdict["safe_response"]
        else:
            response = mock_llm_agent(user_input)

        print(f"Bot: {response}\n")


if __name__ == "__main__":
    main()