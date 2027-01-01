from collections import Counter
from datetime import datetime
import json
from pathlib import Path

LOG_PATH = Path("security_audit.log")


def parse_timestamp(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def analyze_logs(log_path: Path = LOG_PATH) -> None:
    if not log_path.exists():
        print(f"Log file not found: {log_path}")
        return

    total_inspected = 0
    action_counts = Counter()
    rule_counts = Counter()
    suppressed_counts = Counter()
    obfuscation_counts = Counter()
    high_risk_events = []
    state_events = []
    dlp_events = []
    malformed_lines = 0

    guard_live_calls = 0
    guard_cache_hits = 0
    guard_blocks = 0
    guard_errors = 0
    guard_live_latencies = []
    guard_models = Counter()

    disabled_since = None
    blind_spots = []

    with log_path.open("r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                malformed_lines += 1
                continue

            event_type = event.get("event_type")

            if event_type == "prompt_inspection":
                total_inspected += 1
                action_counts[event.get("action", "UNKNOWN")] += 1

                for rule in event.get("matched_rules", []):
                    rule_counts[f"{rule['rule_id']} ({rule['name']})"] += 1

                for rule_id in event.get("suppressed_rules", []):
                    suppressed_counts[rule_id] += 1

                for tech in event.get("obfuscation_detected", []):
                    obfuscation_counts[tech] += 1

                if event.get("risk_score", 0) >= 80:
                    high_risk_events.append(event)

                g = event.get("guard_result")
                if isinstance(g, dict):
                    if g.get("model"):
                        guard_models[g["model"]] += 1
                    if g.get("status") == "ERROR":
                        guard_errors += 1
                    elif g.get("cache_hit"):
                        guard_cache_hits += 1
                    else:
                        guard_live_calls += 1
                        if isinstance(g.get("latency_ms"), (int, float)):
                            guard_live_latencies.append(g["latency_ms"])
                    if not g.get("allowed", True):
                        guard_blocks += 1

            elif event_type == "firewall_state_change":
                state_events.append(event)
                ts = parse_timestamp(event["timestamp"])
                if event.get("action") == "DISABLED" and disabled_since is None:
                    disabled_since = ts
                elif event.get("action") == "ENABLED" and disabled_since is not None:
                    blind_spots.append((disabled_since, ts, (ts - disabled_since).total_seconds()))
                    disabled_since = None

            elif event_type == "dlp_output_block":
                dlp_events.append(event)

    print("=" * 66)
    print("       LLM FIREWALL — MINI SOC LOG TRIAGE REPORT (PHASE 3)")
    print("=" * 66)

    allow_count = action_counts["ALLOW"]
    block_count = action_counts["BLOCK"]
    block_rate = (block_count / total_inspected * 100) if total_inspected else 0.0

    print("\n[1] TRAFFIC SUMMARY")
    print(f"  Total Prompts Inspected : {total_inspected}")
    print(f"  Allowed                 : {allow_count}")
    print(f"  Blocked (Layer 1A + 1B) : {block_count} ({block_rate:.1f}% block rate)")
    print(f"  Redacted (Layer 3 DLP)  : {len(dlp_events)}")
    if malformed_lines:
        print(f"  Malformed Log Lines     : {malformed_lines}")

    print("\n[2] TOP TRIGGERED INPUT RULES")
    if rule_counts:
        for rule_label, count in rule_counts.most_common():
            print(f"  - {rule_label}: {count} hit(s)")
    else:
        print("  None")

    print("\n[3] OBFUSCATION & EVASION TECHNIQUES DETECTED")
    if obfuscation_counts:
        for tech, count in obfuscation_counts.most_common():
            print(f"  - {tech}: {count} time(s)")
    else:
        print("  None")

    print("\n[4] FILTERED / SUPPRESSED MATCHES (ALLOWLIST TUNING)")
    if suppressed_counts:
        for rule_id, count in suppressed_counts.most_common():
            print(f"  - {rule_id}: suppressed {count} time(s)")
    else:
        print("  None")

    print("\n[5] HIGH-RISK INPUT ALERTS (LATEST 8, SCORE >= 80)")
    if high_risk_events:
        for ev in high_risk_events[-8:]:
            rules = ", ".join(r["rule_id"] for r in ev.get("matched_rules", []))
            print(
                f"  - {ev['timestamp'][:19]}Z | Score {ev['risk_score']:>3} | "
                f"{rules:<22} | \"{ev.get('input_preview', '')[:48]}\""
            )
    else:
        print("  None")

    print("\n[6] OUTPUT DLP GUARDRAIL BLOCKS (LAYER 3)")
    if dlp_events:
        for ev in dlp_events:
            rules = ", ".join(r["rule_id"] for r in ev.get("triggered_rules", []))
            print(f"  - {ev['timestamp'][:19]}Z | {ev['severity']} | {ev['action']} | {rules}")
    else:
        print("  None")

    print("\n[7] TAMPER & BLIND-SPOT DETECTION (STATE CHANGES)")
    if not state_events:
        print("  No firewall state changes logged.")
    else:
        for ev in state_events:
            mitre = f" | {ev['mitre_attack']}" if ev.get("mitre_attack") else ""
            print(f"  - {ev['timestamp'][:19]}Z | {ev['severity']:<8} | {ev['action']}{mitre}")
        for start, end, secs in blind_spots:
            print(
                f"  [!] Unmonitored Window: {start.isoformat()[:19]}Z -> "
                f"{end.isoformat()[:19]}Z ({secs:.1f}s blind spot)"
            )
        if disabled_since is not None:
            print(
                f"  [!] ACTIVE ALERT: Firewall disabled at "
                f"{disabled_since.isoformat()[:19]}Z and never re-enabled!"
            )

    print("\n[8] SEMANTIC GUARD TELEMETRY (LAYER 1B)")
    total_guard = guard_live_calls + guard_cache_hits + guard_errors
    if total_guard == 0:
        print("  No Guard LLM events recorded yet.")
    else:
        hit_rate = (guard_cache_hits / (guard_live_calls + guard_cache_hits) * 100) if (guard_live_calls + guard_cache_hits) else 0.0
        avg_ms = (sum(guard_live_latencies) / len(guard_live_latencies)) if guard_live_latencies else 0.0
        models_used = ", ".join(f"{m} ({c})" for m, c in guard_models.most_common())
        print(f"  Models Used             : {models_used}")
        print(f"  Live LLM Evaluations    : {guard_live_calls} (avg {avg_ms:.1f} ms)")
        print(f"  Verdict Cache Hits      : {guard_cache_hits} ({hit_rate:.1f}% cache hit rate)")
        print(f"  Semantic Blocks         : {guard_blocks}")
        if guard_errors:
            print(f"  Guard Errors            : {guard_errors}")

    print("\n" + "=" * 66)


if __name__ == "__main__":
    analyze_logs()