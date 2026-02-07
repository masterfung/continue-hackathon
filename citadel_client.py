"""Citadel client - wraps the Go binary's HTTP API."""
import os
import requests

CITADEL_URL = os.getenv("CITADEL_URL", "http://localhost:9090")


def scan_input(text: str) -> dict:
    """Scan user input for prompt injection attacks."""
    resp = requests.post(
        f"{CITADEL_URL}/scan",
        json={"text": text, "mode": "input"},
        timeout=5,
    )
    resp.raise_for_status()
    return resp.json()


def scan_output(text: str) -> dict:
    """Scan LLM output for credential leaks, indirect injection, etc."""
    resp = requests.post(
        f"{CITADEL_URL}/scan",
        json={"text": text, "mode": "output"},
        timeout=5,
    )
    resp.raise_for_status()
    return resp.json()


def is_blocked(result: dict) -> bool:
    """Check if a scan result indicates the text should be blocked."""
    if "decision" in result:
        return result["decision"] == "BLOCK"
    if "is_safe" in result:
        return not result["is_safe"]
    return False


def threat_summary(result: dict) -> str:
    """Generate a human-readable threat summary from a scan result."""
    parts = []
    if "decision" in result:
        parts.append(f"Decision: {result['decision']}")
        if result.get("heuristic_score"):
            parts.append(f"Heuristic Score: {result['heuristic_score']:.2f}")
        if result.get("reason"):
            parts.append(f"Reason: {result['reason']}")
    if "risk_level" in result:
        parts.append(f"Risk Level: {result['risk_level']}")
        if result.get("findings"):
            parts.append(f"Findings: {', '.join(result['findings'])}")
        if result.get("threat_categories"):
            parts.append(f"Categories: {', '.join(result['threat_categories'])}")
    return " | ".join(parts)
