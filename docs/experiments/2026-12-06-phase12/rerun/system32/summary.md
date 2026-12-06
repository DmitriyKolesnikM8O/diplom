# Experiment summary

- dataset: `system32`
- directory: `C:\Windows\System32`
- date (UTC): 2026-12-06
- files: 1000 of 4177 PE file(s)
- bytes: 493785000 (470.91 MiB)
- wall time: 193.54 s (5.2 files/s, 2.4 MiB/s)
- panics: 0

## Parse status

| status | files |
|---|---|
| complete | 1000 |

## Security score

| level | files |
|---|---|
| clean | 940 |
| low | 1 |
| notice | 59 |

## Findings

| rule | findings | files |
|---|---|---|
| PE-DBG-002 | 24 | 24 |
| PE-ENT-001 | 2 | 2 |
| PE-ENT-002 | 15 | 14 |
| PE-ENT-003 | 8 | 8 |
| PE-IMP-005 | 2 | 2 |
| PE-OPT-008 | 1 | 1 |
| PE-RES-002 | 105 | 50 |
| PE-RICH-003 | 4 | 4 |
| PE-TLS-001 | 13 | 13 |

Files with a structural finding: 91; with an entropy finding: 20.

## False positives

Structural findings outside the documented allowlist: 0 file(s), 0.00%.


## Differential parser (goblin)

- goblin parsed: 1000, rejected: 0, panicked: 0
- agreement on values both parsers reported: format 1000/1000 (100.0%), section count 1000/1000 (100.0%), entry point 1000/1000 (100.0%), image base 1000/1000 (100.0%)

## Time per file

| median | p95 | max |
|---|---|---|
| 49.61 ms | 607.12 ms | 4524.34 ms |
