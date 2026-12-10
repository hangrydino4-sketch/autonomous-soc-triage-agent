# Autonomous SOC Triage & Remediation Agent

An agentic AI security tool built with Python, **Google Gemini (`gemini-2.5-flash`)**, and **Pydantic** that automates initial Security Operations Center (SOC) alert triage, gathers threat intelligence via autonomous function calling, and enforces deterministic safety guardrails before recommending firewall blocks.

---

## Architecture & How It Works

Unlike basic LLM wrappers that simply summarize logs, this agent uses a multi-step **tool-calling and validation pipeline**:

1. **Log Ingestion:** Parses suspicious authentication events (such as SSH brute-force attempts from `/var/log/auth.log`).
2. **Autonomous Tool Calling:** Instead of guessing threat severity, Gemini invokes read-only Python investigation functions (`check_ip_reputation` and `check_recent_successful_logins`) to gather contextual evidence before drawing a conclusion.
3. **Structured Output Enforcement:** Forces the model to return a strict **Pydantic** schema (`TriageReport`) containing `target_ip`, `severity`, `attacker_succeeded`, `evidence_summary`, and `recommended_ufw_command` so downstream automation scripts can parse results reliably.
4. **Deterministic Safety Guardrail:** Passes the AI's proposed remediation command through a Python `ipaddress` validation check (`validate_remediation`) that automatically blocks any `ufw deny` rule targeting private, loopback, or reserved IP ranges (`10.0.0.0/8`, `192.168.0.0/16`, `127.0.0.1`), preventing accidental internal lockouts.

---

## Tech Stack

- **Language:** Python 3.10+
- **AI SDK & Model:** `google-genai` (`gemini-2.5-flash` with Function Calling)
- **Data Validation:** `Pydantic` (Structured JSON Schemas)
- **Security Controls:** Python `ipaddress` module (Deterministic Guardrails) & Linux `UFW`

---

## Quickstart & Setup

### 1. Clone the Repository
```bash
git clone [https://github.com/hangrydino4-sketch/autonomous-soc-triage-agent.git](https://github.com/hangrydino4-sketch/autonomous-soc-triage-agent.git)
cd autonomous-soc-triage-agent
