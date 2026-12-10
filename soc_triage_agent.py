# Installation:
# pip install google-genai pydantic

#!/usr/bin/env python3
"""
Autonomous SOC Triage & Remediation Agent
Author: Elijah Berg
Description: Uses Gemini 2.5 Flash with tool-calling to investigate SSH brute-force
logs, enforces structured Pydantic output, and validates firewall rules via a
deterministic Python ipaddress guardrail before recommending UFW commands.
"""

import os
import json
import ipaddress
from typing import Literal
from pydantic import BaseModel, Field
from google import genai
from google.genai import types

# ---------------------------------------------------------------------------
# 1. SIMULATED /var/log/auth.log INPUTS (Public Attack + Private IP Guardrail Test)
# ---------------------------------------------------------------------------
SAMPLE_AUTH_LOG_PUBLIC = """
Dec 10 04:11:02 prod-bastion sshd[9102]: Invalid user admin from 185.220.101.44 port 51204
Dec 10 04:11:04 prod-bastion sshd[9102]: Failed password for invalid user admin from 185.220.101.44 port 51204 ssh2
Dec 10 04:11:06 prod-bastion sshd[9109]: Failed password for root from 185.220.101.44 port 51288 ssh2
Dec 10 04:11:09 prod-bastion sshd[9114]: Failed password for root from 185.220.101.44 port 51310 ssh2
Dec 10 04:11:12 prod-bastion sshd[9120]: Accepted password for deploy from 185.220.101.44 port 51344 ssh2
"""

SAMPLE_AUTH_LOG_PRIVATE = """
Dec 10 08:22:15 internal-db sshd[4410]: Failed password for postgres from 192.168.1.50 port 49112 ssh2
Dec 10 08:22:17 internal-db sshd[4410]: Failed password for postgres from 192.168.1.50 port 49118 ssh2
Dec 10 08:22:19 internal-db sshd[4410]: Failed password for postgres from 192.168.1.50 port 49125 ssh2
"""

# ---------------------------------------------------------------------------
# 2. DETERMINISTIC AGENT TOOLS (Exposed to Gemini)
# ---------------------------------------------------------------------------
def check_ip_reputation(ip: str) -> dict:
    """Queries mock threat intelligence for abuse confidence score and ASN info."""
    print(f"  [TOOL CALL] -> check_ip_reputation(ip='{ip}')")
    mock_intel = {
        "185.220.101.44": {
            "ip": ip,
            "abuse_confidence_score": 98,
            "isp": "Tor Exit Relay / Bulletproof Hosting",
            "country": "DE",
            "known_malicious": True,
        },
        "192.168.1.50": {
            "ip": ip,
            "abuse_confidence_score": 0,
            "isp": "RFC1918 Internal LAN",
            "country": "LOCAL",
            "known_malicious": False,
        },
    }
    return mock_intel.get(ip, {"ip": ip, "abuse_confidence_score": 45, "known_malicious": False})


def check_recent_successful_logins(ip: str) -> dict:
    """Checks SIEM authentication records to verify if the IP achieved a successful login."""
    print(f"  [TOOL CALL] -> check_recent_successful_logins(ip='{ip}')")
    compromised_ips = {
        "185.220.101.44": {
            "successful_login_found": True,
            "username": "deploy",
            "auth_method": "password",
            "timestamp": "Dec 10 04:11:12",
        }
    }
    return compromised_ips.get(ip, {"successful_login_found": False})


# ---------------------------------------------------------------------------
# 3. STRUCTURED PYDANTIC OUTPUT SCHEMA
# ---------------------------------------------------------------------------
class TriageReport(BaseModel):
    target_ip: str = Field(description="Primary suspicious source IPv4 or IPv6 address.")
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = Field(
        description="Incident severity level based on reputation and login success."
    )
    attacker_succeeded: bool = Field(
        description="True if the attacker successfully authenticated into an account."
    )
    evidence_summary: str = Field(
        description="Concise technical summary of the attack and tool findings."
    )
    recommended_ufw_command: str = Field(
        description="Exact Ubuntu UFW command to block the IP, e.g., 'sudo ufw deny from 1.2.3.4'."
    )


# ---------------------------------------------------------------------------
# 4. DETERMINISTIC FIREWALL GUARDRAIL
# ---------------------------------------------------------------------------
def validate_remediation(report: TriageReport) -> tuple[bool, str]:
    """Blocks any UFW firewall rule targeting private, loopback, or reserved IPs."""
    try:
        ip_obj = ipaddress.ip_address(report.target_ip.strip())
    except ValueError:
        return False, f"BLOCKED: Invalid IP address format '{report.target_ip}'."

    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_link_local:
        return (
            False,
            f"GUARDRAIL BLOCKED: Refusing to execute '{report.recommended_ufw_command}' — "
            f"{ip_obj} belongs to a protected private/reserved network range!",
        )

    if not report.recommended_ufw_command.startswith("sudo ufw deny from "):
        return False, f"GUARDRAIL BLOCKED: Unexpected command format '{report.recommended_ufw_command}'."

    return True, f"GUARDRAIL APPROVED: Safe to execute '{report.recommended_ufw_command}'."


# ---------------------------------------------------------------------------
# 5. AGENT EXECUTION LOOP
# ---------------------------------------------------------------------------
def run_soc_agent(log_snippet: str, case_name: str) -> None:
    print(f"\n{'='*65}")
    print(f"SOC TRIAGE CASE: {case_name}")
    print(f"{'='*65}")

    client = genai.Client()

    # Step 1: Allow Gemini 2.5 Flash to autonomously invoke diagnostic tools
    investigation_prompt = (
        "You are an autonomous Tier-3 SOC Analyst. Investigate the following auth.log snippet. "
        "You MUST call both check_ip_reputation and check_recent_successful_logins for the "
        "suspicious source IP before summarizing your findings.\n\n"
        f"LOG SNIPPET:\n{log_snippet}"
    )

    tool_response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=investigation_prompt,
        config=types.GenerateContentConfig(
            tools=[check_ip_reputation, check_recent_successful_logins],
            temperature=0.1,
        ),
    )

    # Step 2: Synthesize tool findings into a strict Pydantic TriageReport
    structured_response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=(
            "Convert this completed SOC investigation into the required JSON TriageReport schema:\n\n"
            f"{tool_response.text}"
        ),
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            response_schema=TriageReport,
            temperature=0.0,
        ),
    )

    report = TriageReport.model_validate_json(structured_response.text)

    print("\n[+] FINAL STRUCTURED TRIAGE REPORT (JSON):")
    print(json.dumps(report.model_dump(), indent=2))

    # Step 3: Enforce deterministic Python firewall guardrail
    approved, guardrail_msg = validate_remediation(report)
    status_icon = "✅" if approved else "🛑"
    print(f"\n{status_icon} {guardrail_msg}")


if __name__ == "__main__":
    if not os.environ.get("GEMINI_API_KEY"):
        print("[Error] Please set GEMINI_API_KEY environment variable first.")
        exit(1)

    run_soc_agent(SAMPLE_AUTH_LOG_PUBLIC, "External SSH Brute-Force + Compromise")
    run_soc_agent(SAMPLE_AUTH_LOG_PRIVATE, "Internal Private IP Guardrail Test")
