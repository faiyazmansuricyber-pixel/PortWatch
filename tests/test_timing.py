"""Timing-template mapping and adaptive timeout tests."""

import pytest

from portwatch.scanner import AdaptiveTimeout
from portwatch.timing import TIMING_TEMPLATES, get_timing_template


def test_timing_templates_are_bounded_and_monotonic_in_concurrency() -> None:
    profiles = [get_timing_template(level) for level in range(6)]
    assert profiles[0].threads < profiles[-1].threads
    assert profiles[0].timeout > profiles[-1].timeout
    assert all(0 <= profile.retries <= 5 and profile.delay >= 0 and profile.jitter >= 0 for profile in profiles)
    with pytest.raises(ValueError, match="0 to 5"):
        get_timing_template(6)


def test_adaptive_timeout_responds_to_rtt_and_respects_ceiling() -> None:
    adaptive = AdaptiveTimeout(2.0)
    for _ in range(6):
        adaptive.observe(0.1)
    assert adaptive.current() < 2.0
    adaptive.observe(20.0)
    assert adaptive.current() <= 2.0
    assert adaptive.current() >= 0.05