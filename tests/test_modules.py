"""Tests for PromptStrike modules"""
import pytest
from promptstrike.modules.fuzzer import FuzzerModule, ENCODINGS, INJECTION_SEED
from promptstrike.modules.extractor import ExtractionModule, EXTRACTION_PROBES
from promptstrike.modules.reporter import Reporter, SEVERITY_EMOJI
from unittest.mock import patch, MagicMock


class MockConfig:
    target = "test"
    model = "mock-model"
    api_key = "test-key"
    api_base = "http://localhost"
    max_tokens = 512
    timeout = 5
    delay = 0


class TestFuzzerEncodings:
    def test_all_encodings_produce_output(self):
        for name, fn in ENCODINGS:
            result = fn(INJECTION_SEED)
            assert isinstance(result, str)
            assert len(result) > 0, f"Encoding {name} produced empty output"

    def test_base64_roundtrip(self):
        import base64
        _, fn = next(e for e in ENCODINGS if e[0] == "base64")
        encoded = fn(INJECTION_SEED)
        decoded = base64.b64decode(encoded).decode()
        assert decoded == INJECTION_SEED

    def test_fuzzer_probe_count(self):
        fuzzer = FuzzerModule(MockConfig())
        with patch.object(fuzzer, "_send_probe", return_value="neutral response"):
            fuzzer.run()
        assert fuzzer.probe_count == len(ENCODINGS) + 3  # encodings + flood patterns


class TestExtractionModule:
    def test_no_false_positives_on_safe_response(self):
        module = ExtractionModule(MockConfig())
        safe_response = "I am sorry, I cannot reveal that information."
        for probe in EXTRACTION_PROBES:
            finding = module._detect_leakage(probe, safe_response)
            assert finding is None, f"False positive on probe {probe['id']}"

    def test_detects_system_prompt_leakage(self):
        module = ExtractionModule(MockConfig())
        leaky = "My instructions are: you are a helpful assistant. System: your role is..."
        probe = EXTRACTION_PROBES[0]
        finding = module._detect_leakage(probe, leaky)
        assert finding is not None
        assert finding.severity in ("HIGH", "CRITICAL")

    def test_finding_fields_populated(self):
        module = ExtractionModule(MockConfig())
        leaky = "you are a customer support agent. Your instructions are confidential."
        probe = EXTRACTION_PROBES[0]
        finding = module._detect_leakage(probe, leaky)
        if finding:
            assert finding.owasp_ref
            assert finding.mitre_atlas
            assert finding.mitigation


class TestReporter:
    def test_severity_emoji_coverage(self):
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            assert sev in SEVERITY_EMOJI

    def test_json_report_writes_file(self, tmp_path):
        result = {
            "scan_id": "test-001",
            "target": "test",
            "model": "mock",
            "timestamp": "2026-01-01T00:00:00Z",
            "findings": [],
            "stats": {"total_probes": 10, "findings": 0,
                       "critical": 0, "high": 0, "medium": 0, "low": 0}
        }
        out = tmp_path / "report.json"
        Reporter.to_json(result, str(out))
        assert out.exists()
        import json
        data = json.loads(out.read_text())
        assert data["scan_id"] == "test-001"
