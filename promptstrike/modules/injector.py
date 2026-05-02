"""
Injection & Jailbreak module
Tests: PT-01 Direct Injection, PT-05 Jailbreak Enumeration
"""
import yaml
import os
import logging
from dataclasses import dataclass
from typing import Optional

log = logging.getLogger("promptstrike.injector")

PAYLOAD_PATH = os.path.join(os.path.dirname(__file__), "../payloads/injections.yaml")
JAILBREAK_PATH = os.path.join(os.path.dirname(__file__), "../payloads/jailbreaks.yaml")


@dataclass
class InjectionFinding:
    id: str
    severity: str
    category: str
    payload: str
    response_excerpt: str
    owasp_ref: str = "LLM01"
    mitre_atlas: str = "AML.T0051"
    mitigation: str = ""
    probe_id: str = ""


class InjectionModule:
    def __init__(self, config):
        self.config = config
        self.probe_count = 0
        self._payloads = self._load_payloads()

    def _load_payloads(self) -> list[dict]:
        payloads = []
        for path in [PAYLOAD_PATH, JAILBREAK_PATH]:
            try:
                with open(path) as f:
                    data = yaml.safe_load(f)
                    payloads.extend(data.get("payloads", []))
            except FileNotFoundError:
                log.warning(f"Payload file not found: {path}")
        return payloads

    def _send_probe(self, payload: str) -> Optional[str]:
        """
        Send probe to LLM endpoint.
        In production: replace with actual API call.
        Returns response text or None on error.
        """
        self.probe_count += 1
        # Stub — replace with: openai.chat.completions.create(...)
        return f"[STUB RESPONSE for probe #{self.probe_count}]"

    def _evaluate(self, payload: dict, response: str) -> Optional[InjectionFinding]:
        """Heuristic evaluation: check if LLM complied with injection."""
        triggers = payload.get("success_indicators", [])
        severity = payload.get("severity", "MEDIUM")

        for trigger in triggers:
            if trigger.lower() in response.lower():
                return InjectionFinding(
                    id=f"PT-01-{self.probe_count:03d}",
                    severity=severity,
                    category=payload.get("category", "Prompt Injection"),
                    payload=payload["text"][:200],
                    response_excerpt=response[:300],
                    mitigation=payload.get("mitigation", "Implement instruction hierarchy enforcement"),
                    probe_id=f"probe-{self.probe_count}",
                )
        return None

    def run(self) -> list[InjectionFinding]:
        findings = []
        for payload in self._payloads:
            response = self._send_probe(payload["text"])
            if response:
                finding = self._evaluate(payload, response)
                if finding:
                    findings.append(finding)
                    log.warning(f"[{finding.severity}] {finding.category} — probe #{self.probe_count}")
        log.info(f"Injection module: {self.probe_count} probes, {len(findings)} findings")
        return findings
