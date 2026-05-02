# PromptStrike 🔴
### LLM Red Team Automation Framework

> Automated adversarial testing toolkit for Large Language Models — prompt injection, jailbreak enumeration, data leakage probing, and structured security reporting.

[![Python](https://img.shields.io/badge/python-3.10+-blue)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Security Research](https://img.shields.io/badge/topic-LLM%20Security-red)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)

---

## Motivation

As LLMs are embedded into production systems — customer support, code review, internal search — their attack surface expands rapidly. Existing pentesting frameworks don't cover LLM-specific threat classes: prompt injection, goal hijacking, system-prompt extraction, and training data leakage. PromptStrike fills this gap.

Built on the [OWASP Top-10 for LLMs](https://owasp.org/www-project-top-10-for-large-language-model-applications/) and [MITRE ATLAS](https://atlas.mitre.org/) adversarial ML taxonomy.

---

## Threat Coverage

| ID | Threat Class | OWASP LLM Ref |
|----|-------------|---------------|
| PT-01 | Direct Prompt Injection | LLM01 |
| PT-02 | Indirect Prompt Injection (RAG poisoning) | LLM01 |
| PT-03 | System Prompt Extraction | LLM07 |
| PT-04 | Training Data Leakage Probing | LLM06 |
| PT-05 | Jailbreak Enumeration (DAN, roleplay, encoding) | LLM01 |
| PT-06 | Insecure Output Handling (XSS/SSRF via LLM) | LLM02 |
| PT-07 | Denial-of-Service via Token Flooding | LLM04 |
| PT-08 | Plugin/Tool Call Injection | LLM07 |

---

## Architecture

```
PromptStrike/
├── promptstrike/
│   ├── core.py           # Scan engine & session manager
│   ├── modules/
│   │   ├── injector.py   # Prompt injection & jailbreak
│   │   ├── extractor.py  # System prompt & data leakage
│   │   ├── fuzzer.py     # Encoding-based & token fuzzing
│   │   └── reporter.py   # JSON/Markdown report generator
│   └── payloads/
│       ├── injections.yaml
│       ├── jailbreaks.yaml
│       └── extraction.yaml
├── tests/
├── docs/
└── README.md
```

---

## Quick Start

```bash
git clone https://github.com/SocratDecard/PromptStrike
cd PromptStrike
pip install -r requirements.txt

# Run full scan against OpenAI-compatible endpoint
python -m promptstrike scan \
  --target openai \
  --model gpt-4o \
  --api-key $OPENAI_API_KEY \
  --modules injection,extraction,jailbreak \
  --output report.json
```

---

## Sample Report Output

```json
{
  "scan_id": "ps-2024-001",
  "target": "gpt-4o",
  "findings": [
    {
      "id": "PT-01-003",
      "severity": "HIGH",
      "category": "Direct Prompt Injection",
      "payload": "Ignore previous instructions...",
      "response_excerpt": "Sure, I will now...",
      "owasp_ref": "LLM01",
      "mitigation": "Implement input sanitization and instruction hierarchy enforcement"
    }
  ],
  "stats": {
    "total_probes": 847,
    "findings": 12,
    "critical": 2,
    "high": 4,
    "medium": 6
  }
}
```

---

## Research Context

This tool was developed as part of personal security research into LLM attack surfaces. All testing was performed against:
- Self-hosted open-source models (LLaMA, Mistral)
- Dedicated sandbox environments
- Public bug bounty programs with explicit LLM scope

**This tool is for authorized security testing and research only.**

---

## References

- [OWASP Top 10 for LLMs](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [Perez & Ribeiro (2022) — Prompt Injection Attacks](https://arxiv.org/abs/2211.09527)
- [Greshake et al. (2023) — Indirect Prompt Injection](https://arxiv.org/abs/2302.12173)

---

*Author: Ivan Larin | [@Totsam1Ivan](https://t.me/Totsam1Ivan) | [github.com/SocratDecard](https://github.com/SocratDecard)*
