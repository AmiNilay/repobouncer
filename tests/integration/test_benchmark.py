"""Regression guard on detection / false-positive rates (corpus-relative; skipped without the tools)."""
import pytest

from tests.benchmark.runner import run_benchmark

# Floors sit slightly below the measured values so network/advisory drift does not cause flakiness,
# but a real regression (a rule broken, a scanner dropping findings) fails loudly.
FLOORS = {
    "secrets": (0.90, 0.10),
    "dependencies": (0.85, 0.15),
    "code": (0.55, 0.15),
    "configuration": (0.90, 0.10),
    "agents": (0.90, 0.10),
}


@pytest.fixture(scope="module")
def results(gitleaks_binary, osv_binary, semgrep_binary):
    return run_benchmark({"gitleaks": gitleaks_binary, "osv": osv_binary, "semgrep": semgrep_binary})


@pytest.mark.parametrize("module", list(FLOORS))
def test_rates_meet_floor(results, module):
    m = results["modules"][module]
    if "skipped" in m:
        pytest.skip(m["skipped"])
    min_detect, max_fp = FLOORS[module]
    assert m["detection_rate"] >= min_detect, f"{module} missed: {m['missed']}"
    assert m["false_positive_rate"] <= max_fp, f"{module} false positives: {m['false_positive_cases']}"
