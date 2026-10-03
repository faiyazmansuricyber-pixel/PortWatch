"""Polite scan pacing templates; these settings do not perform evasion."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TimingTemplate:
    """Connection concurrency, timeout, retry, delay, and pacing-jitter values."""

    level: int
    threads: int
    timeout: float
    retries: int
    delay: float
    jitter: float
    label: str


TIMING_TEMPLATES = {
    0: TimingTemplate(0, 1, 5.0, 3, 1.0, 0.25, "very cautious"),
    1: TimingTemplate(1, 10, 3.0, 2, 0.25, 0.08, "cautious"),
    2: TimingTemplate(2, 100, 1.0, 1, 0.05, 0.02, "polite default"),
    3: TimingTemplate(3, 200, 0.75, 1, 0.02, 0.01, "balanced"),
    4: TimingTemplate(4, 300, 0.5, 0, 0.005, 0.002, "fast"),
    5: TimingTemplate(5, 400, 0.35, 0, 0.0, 0.0, "fastest"),
}


def get_timing_template(level: int) -> TimingTemplate:
    """Return the selected template or a clear validation error."""
    try:
        return TIMING_TEMPLATES[int(level)]
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("Timing must be an integer from 0 to 5.") from exc