# Experiment summary

- dataset: `system32`
- directory: `C:\Windows\System32`
- date (UTC): 2026-12-07
- files: 1000 of 4177 PE file(s)
- bytes: 493785000 (470.91 MiB)
- wall time: 161.31 s (6.2 files/s, 2.9 MiB/s)
- panics: 0

## Parse status

| status | files |
|---|---|
| complete | 1000 |

## Security score

| level | files |
|---|---|
| clean | 990 |
| notice | 10 |

## Findings

| rule | findings | files |
|---|---|---|
| PE-DBG-002 | 24 | 24 |
| PE-ENT-001 | 2 | 2 |
| PE-ENT-002 | 1 | 1 |
| PE-ENT-003 | 8 | 8 |
| PE-IMP-005 | 2 | 2 |
| PE-OPT-008 | 1 | 1 |
| PE-RES-002 | 50 | 50 |
| PE-RICH-003 | 4 | 4 |
| PE-TLS-001 | 13 | 13 |

Files with a structural finding: 42; with an entropy finding: 58.

## False positives

Structural findings outside the documented allowlist: 0 file(s), 0.00%.


## Differential parser (goblin)

- goblin parsed: 1000, rejected: 0, panicked: 0
- agreement on values both parsers reported: format 1000/1000 (100.0%), section count 1000/1000 (100.0%), entry point 1000/1000 (100.0%), image base 1000/1000 (100.0%)

## Time per file

| median | p95 | max |
|---|---|---|
| 39.06 ms | 479.37 ms | 4264.19 ms |
