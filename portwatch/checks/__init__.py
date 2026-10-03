"""Detection-only checks for completed PortWatch host results.

Finding fields: severity, reason, recommendation, what_it_is, why_it_matters,
how_to_fix, port, and rule. Optional fields include cvss and evidence.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any, Callable, TypedDict

from ..risk import SEVERITY_POINTS, risk_level


class Finding(TypedDict, total=False):
    severity: str
    reason: str
    recommendation: str
    what_it_is: str
    why_it_matters: str
    how_to_fix: str
    port: int | None
    rule: str
    cvss: float
    evidence: dict[str, Any]


Check = Callable[[dict[str, Any]], list[Finding]]
_REQUIRED = {"severity", "reason", "recommendation", "what_it_is", "why_it_matters", "how_to_fix", "port", "rule"}
_SEVERITIES = set(SEVERITY_POINTS)
_BUNDLED_DIR = Path(__file__).parent


def make_finding(
    severity: str,
    reason: str,
    recommendation: str,
    what_it_is: str,
    why_it_matters: str,
    how_to_fix: str,
    port: int | None,
    rule: str,
    **optional: Any,
) -> Finding:
    """Build a finding using the shared bundled-check schema."""
    return {
        "severity": severity, "reason": reason, "recommendation": recommendation,
        "what_it_is": what_it_is, "why_it_matters": why_it_matters,
        "how_to_fix": how_to_fix, "port": port, "rule": rule, **optional,
    }


def load_checks(checks_dir: str | Path | None = None) -> list[tuple[str, Check]]:
    """Load bundled checks and top-level Python checks from an optional directory."""
    sources = [_BUNDLED_DIR]
    if checks_dir is not None:
        custom = Path(checks_dir)
        if not custom.is_dir():
            raise ValueError(f"Checks directory does not exist: {custom}")
        sources.append(custom)
    loaded: list[tuple[str, Check]] = []
    seen: set[Path] = set()
    for source in sources:
        for path in sorted(source.glob("*.py")):
            resolved = path.resolve()
            if path.name == "__init__.py" or resolved in seen:
                continue
            seen.add(resolved)
            module_name = f"portwatch_external_check_{abs(hash(str(resolved)))}"
            spec = importlib.util.spec_from_file_location(module_name, resolved)
            if spec is None or spec.loader is None:
                raise ValueError(f"Cannot load check module: {resolved}")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            run = getattr(module, "run", None)
            if not callable(run):
                raise ValueError(f"Check module must expose run(host_result): {resolved}")
            loaded.append((path.stem, run))
    return loaded


def run_checks(
    host_result: dict[str, Any],
    checks_dir: str | Path | None = None,
    loaded_checks: list[tuple[str, Check]] | None = None,
) -> list[Finding]:
    """Execute loaded checks and reject results that violate the Finding schema."""
    findings: list[Finding] = []
    for name, check in loaded_checks if loaded_checks is not None else load_checks(checks_dir):
        result = check(host_result)
        if not isinstance(result, list):
            raise ValueError(f"Check {name!r} must return a list of Finding dictionaries.")
        for finding in result:
            if not isinstance(finding, dict) or not _REQUIRED <= finding.keys():
                raise ValueError(f"Check {name!r} returned a Finding missing required fields.")
            if finding["severity"] not in _SEVERITIES:
                raise ValueError(f"Check {name!r} returned an unsupported severity.")
            if finding["port"] is not None and (not isinstance(finding["port"], int) or not 1 <= finding["port"] <= 65535):
                raise ValueError(f"Check {name!r} returned an invalid port.")
            findings.append(finding)
    return findings


def apply_checks(
    host_result: dict[str, Any],
    checks_dir: str | Path | None = None,
    loaded_checks: list[tuple[str, Check]] | None = None,
) -> dict[str, Any]:
    """Merge plugin findings into an assessed host and refresh its risk score."""
    findings = host_result.setdefault("findings", [])
    existing = {(item.get("port"), item.get("rule")) for item in findings}
    for finding in run_checks(host_result, checks_dir, loaded_checks):
        key = (finding["port"], finding["rule"])
        if key not in existing:
            findings.append(finding)
            existing.add(key)
    host_result["risk_score"] = min(100, sum(SEVERITY_POINTS[item["severity"]] for item in findings))
    host_result["risk_level"] = risk_level(findings)
    return host_result