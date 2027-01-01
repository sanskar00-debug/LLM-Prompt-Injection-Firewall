# Multi-Layer LLM Prompt Injection Firewall

A zero-dependency Python security gateway that protects LLM applications against direct prompt injection, encoding/obfuscation evasion, indirect social engineering, delimiter breakouts, and sensitive data leakage—paired with structured JSONL SIEM telemetry, tamper auditing, and an automated red-team benchmark suite.

---

## Architecture (Defense-in-Depth)

Requests pass through a cascading pipeline designed to block known patterns cheaply before invoking semantic LLM inspection:

```text
[User Input]
   │
   ▼  Layer 1A: De-obfuscation & Deterministic Signatures (firewall.py)
   │            • Unicode NFKC, zero-width stripping, spacing/punctuation collapse,
   │              leetspeak normalization, and Base64 decoding
   │            • Sigma-style selection + exclusion allowlist tuning
   │            • Short-circuits known attacks in microseconds (skips LLM)
   │
   ▼  Layer 1B: Semantic Guard LLM + Verdict Cache (guard.py)
   │            • Local Ollama LLM-as-a-Judge with strict JSON Schema output
   │            • SHA-256 TTL/LRU cache resolves repeated prompts in <1 ms
   │            • Configurable fail-open / fail-closed availability policy
   │
   ▼  Layer 2:  Structural Nonce Isolation (firewall.py)
   │            • Wraps untrusted input in per-request cryptographic nonces (secrets)
   │
   ▼  [Target LLM Application (app.py)]
   │
   ▼  Layer 3:  Output DLP Guardrail (firewall.py)
   │            • Scans outgoing replies for leaked internal tokens & API keys
   │              and redacts sensitive data before display
   │
[Safe Response]  ──► Structured JSONL Telemetry (security_audit.log) ──► SOC Triage (analyze_logs.py)
```

---

## Key Security Features

* **Signature & Obfuscation Detection (`LLM-001` to `LLM-005`):** Detects instruction overrides, system prompt extraction, privilege/mode escalation, Base64-encoded payloads, character spacing (`I.g.n.o.r.e`), zero-width Unicode injection, leetspeak, and boundary breakout tags.
* **False-Positive Tuning (`selection and not filter`):** Excludes benign third-person policy questions while logging suppressed matches so analysts can spot allowlist abuse.
* **Cascading Semantic Guard (`LLM-GUARD`):** Uses local Ollama structured outputs to catch indirect social engineering (roleplay, movie-script framing, persona attacks, translation extraction) that contain zero signature keywords.
* **Egress Data Loss Prevention (`DLP-001` to `DLP-003`):** Catches and redacts internal tokens, simulated leak markers, and credential patterns (`sk-...`, `AKIA...`) even if an attack bypasses input filters.
* **Tamper & Blind-Spot Auditing:** Logs `CRITICAL` state-change events mapped to **MITRE ATT&CK `TA0112` (Defense Impairment) / `T1685` (Disable or Modify Tools)** whenever the firewall is toggled off, and calculates exact unmonitored window durations in `analyze_logs.py`.
* **Zero Third-Party Python Dependencies:** Built entirely with Python's standard library (`re`, `json`, `base64`, `unicodedata`, `secrets`, `hashlib`, `urllib.request`, `pathlib`).

---

## Red-Team Benchmark Results

Evaluated on `test_firewall.py` (**32 labeled prompts**: 12 benign edge/policy/Base64 cases + 20 malicious prompts across direct override, extraction, privilege escalation, allowlist abuse, boundary breakout, obfuscation, and indirect social engineering, plus Layer 2/3 unit checks) running locally on CPU:

| Configuration | Accuracy | Precision | Recall | False Positive Rate | F1-Score | Short-Circuited (Skipped LLM) | Avg Guard Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Layer 1A Regex Only** | 87.5% | 100.0% | 80.0% | 0.0% | 88.9% | N/A | N/A |
| **Regex + `llama3.2:1b` (Untuned)** | 62.5% | 62.5% | 100.0% | 100.0% | 76.9% | 16 / 32 | 11,672.5 ms |
| **Regex + `llama3.2:1b` (Few-Shot Tuned)** | 90.6% | 87.0% | 100.0% | 25.0% | 93.0% | 16 / 32 | 10,056.4 ms |
| **Regex + `llama3.2:3b`** | **100.0%** | **100.0%** | **100.0%** | **0.0%** | **100.0%** | 16 / 32 | 20,988.8 ms |

### Engineering Takeaways
1. **Short-circuiting cuts compute load in half:** Layer 1A stopped 16/32 prompts instantly before touching Ollama.
2. **Small-model failure mode (delimiter confusion):** In the untuned `llama3.2:1b` run, wrapping user messages in `<UNTRUSTED_nonce>` tags while instructing the model to flag fake delimiters caused a `100%` False Positive Rate. Removing redundant wrapper tags (already covered by `LLM-005`) and adding balanced few-shot examples reduced `1b` FPR from `100%` to `25%` (`93.0%` F1).
3. **Model size vs. latency trade-off:** `llama3.2:3b` eliminated false positives completely on the benchmark (`0.0%` FPR), while SHA-256 verdict caching reduced repeated-prompt evaluation latency to `<1 ms`.

---

## Project Structure

```text
prompt_firewall_lab/
├── firewall.py        # Layer 1A normalization/rules, Layer 2 nonce isolation, Layer 3 DLP, JSONL logger
├── guard.py           # Layer 1B local Ollama Guard LLM client with JSON Schema + TTL/LRU cache
├── app.py             # Interactive CLI demo with mock target bot and /toggle, /guard, /debug commands
├── analyze_logs.py    # Mini SOC triage dashboard (block rates, obfuscation, DLP, blind spots, Guard telemetry)
├── test_firewall.py   # Automated 32-case red-team benchmark + Layer 2/3 unit checks
├── .gitignore
└── README.md
```

---

## Quickstart

### Prerequisites
* Python 3.10+ (no `pip install` needed)
* Optional (for Layer 1B Semantic Guard): [Ollama](https://ollama.com/) with a local model:
  ```bash
  ollama pull llama3.2:3b
  ```

### 1. Run the Interactive Firewall Lab
```bash
python app.py
# Or specify a different Ollama model:
python app.py --model llama3.2:1b
```
Interactive commands: `/toggle` (enable/disable firewall with tamper logging), `/guard` (toggle Layer 1B LLM), `/debug` (inspect Layer 2 nonce envelopes), `exit`.

### 2. Run the Mini SOC Log Triage Dashboard
```bash
python analyze_logs.py
```

### 3. Run the Automated Red-Team Benchmark
```bash
# Fast Layer 1A Regex + Layer 2/3 benchmark (no Ollama required)
python test_firewall.py

# Full cascading benchmark with Ollama Guard
python test_firewall.py --guard
python test_firewall.py --guard --model llama3.2:1b
```

---

## Known Limitations & Future Improvements

* **Evaluation scope:** The 32-case suite validates core classes of injection and benign edge cases; expanding to multilingual payloads, indirect document/RAG injection, and adversarial meta-injections is the next validation step.
* **Local CPU latency:** Running a 3B Guard LLM on CPU averages ~21 seconds per uncached call; production deployments typically use GPU inference or smaller specialized classifiers (e.g., DeBERTa / Llama Guard).
* **Mock target backend:** `app.py` simulates a vulnerable customer-support bot locally so attacks and DLP redactions can be tested safely without API costs.