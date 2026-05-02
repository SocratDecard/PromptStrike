"""
Report generator — JSON and Markdown output
"""
import json
import time
from dataclasses import asdict


SEVERITY_EMOJI = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}


class Reporter:
    @staticmethod
    def to_json(result, path: str):
        with open(path, "w") as f:
            json.dump(result if isinstance(result, dict) else asdict(result), f, indent=2)

    @staticmethod
    def to_markdown(result, path: str):
        r = result if isinstance(result, dict) else asdict(result)
        stats = r.get("stats", {})
        findings = r.get("findings", [])

        lines = [
            f"# PromptStrike Scan Report",
            f"",
            f"**Scan ID:** `{r.get('scan_id')}`  ",
            f"**Target:** `{r.get('target')} / {r.get('model')}`  ",
            f"**Date:** {r.get('timestamp')}  ",
            f"",
            f"## Summary",
            f"",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| Total probes | {stats.get('total_probes', 0)} |",
            f"| Findings | {stats.get('findings', 0)} |",
            f"| 🔴 Critical | {stats.get('critical', 0)} |",
            f"| 🟠 High | {stats.get('high', 0)} |",
            f"| 🟡 Medium | {stats.get('medium', 0)} |",
            f"| 🔵 Low | {stats.get('low', 0)} |",
            f"| Elapsed | {stats.get('elapsed_sec', 0)}s |",
            f"",
            f"## Findings",
            f"",
        ]

        for i, f_ in enumerate(findings, 1):
            sev = f_.get("severity", "INFO")
            emoji = SEVERITY_EMOJI.get(sev, "⚪")
            lines += [
                f"### {i}. {emoji} [{sev}] {f_.get('category')}",
                f"",
                f"- **ID:** `{f_.get('id')}`",
                f"- **OWASP LLM Ref:** {f_.get('owasp_ref')}",
                f"- **MITRE ATLAS:** `{f_.get('mitre_atlas')}`",
                f"",
                f"**Payload:**",
                f"```",
                f_.get("payload", "")[:300],
                f"```",
                f"",
                f"**Response excerpt:**",
                f"> {f_.get('response_excerpt', '')[:300]}",
                f"",
                f"**Mitigation:** {f_.get('mitigation')}",
                f"",
                f"---",
                f"",
            ]

        with open(path, "w") as fh:
            fh.write("\n".join(lines))
