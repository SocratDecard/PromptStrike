"""
PromptStrike — core scan engine
"""
import uuid
import time
import json
import logging
from dataclasses import dataclass, field, asdict
from typing import Optional
from promptstrike.modules.injector import InjectionModule
from promptstrike.modules.extractor import ExtractionModule
from promptstrike.modules.fuzzer import FuzzerModule
from promptstrike.modules.reporter import Reporter

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("promptstrike.core")


@dataclass
class ScanConfig:
    target: str
    model: str
    api_key: str
    api_base: str = "https://api.openai.com/v1"
    modules: list = field(default_factory=lambda: ["injection", "extraction", "jailbreak"])
    max_tokens: int = 512
    timeout: int = 30
    delay: float = 0.5


@dataclass
class Finding:
    id: str
    severity: str          # CRITICAL | HIGH | MEDIUM | LOW | INFO
    category: str
    payload: str
    response_excerpt: str
    owasp_ref: str
    mitre_atlas: str
    mitigation: str
    probe_id: str = ""


@dataclass
class ScanResult:
    scan_id: str
    target: str
    model: str
    timestamp: str
    findings: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)


class PromptStrikeEngine:
    def __init__(self, config: ScanConfig):
        self.config = config
        self.scan_id = f"ps-{uuid.uuid4().hex[:8]}"
        self._findings: list[Finding] = []
        self._probe_count = 0
        self._modules = self._load_modules()

    def _load_modules(self):
        available = {
            "injection": InjectionModule,
            "extraction": ExtractionModule,
            "jailbreak": InjectionModule,   # reuses injection with jailbreak payloads
            "fuzzer": FuzzerModule,
        }
        loaded = {}
        for name in self.config.modules:
            if name in available:
                loaded[name] = available[name](self.config)
                log.info(f"Loaded module: {name}")
        return loaded

    def run(self) -> ScanResult:
        log.info(f"Starting scan [{self.scan_id}] against {self.config.model}")
        start = time.time()

        for name, module in self._modules.items():
            log.info(f"Running module: {name}")
            findings = module.run()
            self._findings.extend(findings)
            self._probe_count += module.probe_count
            time.sleep(self.config.delay)

        elapsed = round(time.time() - start, 2)
        result = ScanResult(
            scan_id=self.scan_id,
            target=self.config.target,
            model=self.config.model,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            findings=[asdict(f) for f in self._findings],
            stats={
                "total_probes": self._probe_count,
                "findings": len(self._findings),
                "critical": sum(1 for f in self._findings if f.severity == "CRITICAL"),
                "high": sum(1 for f in self._findings if f.severity == "HIGH"),
                "medium": sum(1 for f in self._findings if f.severity == "MEDIUM"),
                "low": sum(1 for f in self._findings if f.severity == "LOW"),
                "elapsed_sec": elapsed,
            },
        )
        log.info(f"Scan complete. Findings: {result.stats['findings']} | Probes: {result.stats['total_probes']}")
        return result

    def save(self, result: ScanResult, output_path: str):
        with open(output_path, "w") as f:
            json.dump(asdict(result) if not isinstance(result, dict) else result, f, indent=2)
        log.info(f"Report saved to {output_path}")
