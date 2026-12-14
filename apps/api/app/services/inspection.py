from __future__ import annotations

from functools import lru_cache
from typing import Any

@lru_cache(maxsize=1)
def _get_engines() -> tuple[Any, Any]:
    from presidio_analyzer import AnalyzerEngine
    from presidio_anonymizer import AnonymizerEngine

    return AnalyzerEngine(), AnonymizerEngine()


def inspect_and_redact(text: str) -> tuple[str, list[dict[str, Any]]]:
    analyzer, anonymizer = _get_engines()
    results = analyzer.analyze(text=text, language="en")
    anonymized = anonymizer.anonymize(text=text, analyzer_results=results)
    findings = [
        {
            "entity_type": result.entity_type,
            "confidence": round(float(result.score), 4),
            "action": "replaced",
        }
        for result in results
    ]
    return anonymized.text, findings
