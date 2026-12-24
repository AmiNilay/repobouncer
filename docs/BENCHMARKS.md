# RepoBouncer benchmark

Generated 2026-12-25 on Windows-10-10.0.26300-SP0.

These numbers describe detection **on this labeled corpus only** (`tests/benchmark/corpus.py`). They are not a
claim about real-world detection rates; no scanner finds every vulnerability. Dependency results depend on the
advisory database at the time of the run. Run time includes rule/advisory network lookups.

Caveats: the secrets, configuration and AI tool cases were written alongside their rules, so those scores are
optimistic; the Semgrep and OSV cases test third-party engines and are the more independent measurement.
Regenerate with `python -m tests.benchmark.runner --write docs/BENCHMARKS.md`.

| Module | Detected | Detection rate | False positives | FP rate | Scan time |
|---|---|---|---|---|---|
| Secrets (Gitleaks) | 11/11 | 100% | 0/10 | 0% | 1.28s |
| Dependencies (OSV-Scanner) | 7/7 | 100% | 0/3 | 0% | 6.67s |
| Static analysis (Semgrep) | 8/13 | 62% | 0/9 | 0% | 11.22s |
| Configuration (native) | 10/10 | 100% | 0/6 | 0% | 0.09s |
| AI tool settings (native) | 10/10 | 100% | 0/6 | 0% | 0.5s |

## Misses and false positives

* **Secrets (Gitleaks)** missed: none; false positives: none
* **Dependencies (OSV-Scanner)** missed: none; false positives: none
* **Static analysis (Semgrep)** missed: sast-py-yaml-load, sast-py-sqli, sast-js-innerhtml, sast-java-runtime-exec, sast-ts-md5; false positives: none
* **Configuration (native)** missed: none; false positives: none
* **AI tool settings (native)** missed: none; false positives: none
