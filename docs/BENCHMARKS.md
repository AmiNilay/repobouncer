# RepoBouncer benchmark

Generated 2026-11-05 on Windows-10-10.0.26300-SP0.

These numbers describe detection **on this labeled corpus only** (`tests/benchmark/corpus.py`). They are not a
claim about real-world detection rates; no scanner finds every vulnerability. Dependency results depend on the
advisory database at the time of the run. Run time includes rule/advisory network lookups.

Caveats: the secrets and configuration cases were written alongside their rules, so those scores are
optimistic; the Semgrep and OSV cases test third-party engines and are the more independent measurement.
Regenerate with `python -m tests.benchmark.runner --write docs/BENCHMARKS.md`.

| Module | Detected | Detection rate | False positives | FP rate | Scan time |
|---|---|---|---|---|---|
| Secrets (Gitleaks) | 11/11 | 100% | 0/10 | 0% | 0.95s |
| Dependencies (OSV-Scanner) | 7/7 | 100% | 0/3 | 0% | 6.31s |
| Static analysis (Semgrep) | 8/13 | 62% | 0/9 | 0% | 9.72s |
| Configuration (native) | 10/10 | 100% | 0/6 | 0% | 0.17s |

## Misses and false positives

* **Secrets (Gitleaks)** missed: none; false positives: none
* **Dependencies (OSV-Scanner)** missed: none; false positives: none
* **Static analysis (Semgrep)** missed: sast-py-yaml-load, sast-py-sqli, sast-js-innerhtml, sast-java-runtime-exec, sast-ts-md5; false positives: none
* **Configuration (native)** missed: none; false positives: none
