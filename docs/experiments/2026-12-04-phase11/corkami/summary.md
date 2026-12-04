# Experiment summary

- dataset: `corkami`
- directory: `corpus\corkami\PE\bin`
- date (UTC): 2026-12-04
- files: 227 of 227 PE file(s)
- bytes: 70523457 (67.26 MiB)
- wall time: 35.86 s (6.3 files/s, 1.9 MiB/s)
- panics: 0
- corkami commit: `6d277c83efdceb6916ee8c6efe6ff0639cc6193f`

## Parse status

| status | files |
|---|---|
| complete | 197 |
| failed | 4 |
| partial | 26 |

Parse failures: d_nonnull.dll, d_tiny.dll, dosZMXP.exe, exe2pe.exe

## Security score

| level | files |
|---|---|
| clean | 3 |
| critical | 2 |
| high | 5 |
| low | 202 |
| suspicious | 11 |

## Findings

| rule | findings | files |
|---|---|---|
| PE-CERT-001 | 8 | 5 |
| PE-COFF-001 | 23 | 23 |
| PE-DBG-001 | 5 | 5 |
| PE-ENT-001 | 1 | 1 |
| PE-EXP-001 | 4 | 4 |
| PE-EXP-003 | 1 | 1 |
| PE-IMP-001 | 11 | 11 |
| PE-IMP-002 | 1 | 1 |
| PE-IMP-003 | 41 | 11 |
| PE-IMP-004 | 19 | 19 |
| PE-OPT-002 | 18 | 18 |
| PE-OPT-003 | 188 | 188 |
| PE-OPT-004 | 2 | 2 |
| PE-OPT-005 | 1 | 1 |
| PE-OPT-006 | 20 | 20 |
| PE-OPT-008 | 6 | 6 |
| PE-OPT-013 | 3 | 3 |
| PE-OVL-001 | 29 | 29 |
| PE-OVL-003 | 3 | 3 |
| PE-OVL-005 | 1 | 1 |
| PE-OVL-006 | 2 | 2 |
| PE-RES-001 | 3 | 3 |
| PE-RICH-001 | 1 | 1 |
| PE-RICH-003 | 1 | 1 |
| PE-SEC-001 | 100 | 3 |
| PE-SEC-002 | 4102 | 7 |
| PE-SEC-003 | 108 | 11 |
| PE-SEC-005 | 4424 | 2 |
| PE-SEC-007 | 8506 | 195 |
| PE-SEC-012 | 4103 | 7 |
| PE-SEC-019 | 4 | 4 |
| PE-TLS-001 | 17 | 17 |
| PE-TLS-002 | 5 | 5 |

Files with a structural finding: 226; with an entropy finding: 1.

## Corkami recall

- file recall: 52/52 (100.0%)
- expectation recall: 56/56 (100.0%)

| category | expected | matched | recall |
|---|---|---|---|
| COFF | 12 | 12 | 100% |
| EXP | 1 | 1 | 100% |
| IMP | 5 | 5 | 100% |
| OPT | 13 | 13 | 100% |
| OVL | 4 | 4 | 100% |
| RES | 1 | 1 | 100% |
| SEC | 7 | 7 | 100% |
| TLS | 13 | 13 | 100% |

| rule | expected | matched | observed |
|---|---|---|---|
| PE-COFF-001 | 12 | 12 | 23 |
| PE-EXP-003 | 1 | 1 | 1 |
| PE-IMP-001 | 1 | 1 | 11 |
| PE-IMP-002 | 1 | 1 | 1 |
| PE-IMP-003 | 2 | 2 | 41 |
| PE-IMP-004 | 1 | 1 | 19 |
| PE-OPT-003 | 9 | 9 | 188 |
| PE-OPT-004 | 1 | 1 | 2 |
| PE-OPT-006 | 3 | 3 | 20 |
| PE-OVL-001 | 4 | 4 | 29 |
| PE-RES-001 | 1 | 1 | 3 |
| PE-SEC-001 | 1 | 1 | 100 |
| PE-SEC-002 | 1 | 1 | 4102 |
| PE-SEC-012 | 5 | 5 | 4103 |
| PE-TLS-001 | 12 | 12 | 17 |
| PE-TLS-002 | 1 | 1 | 5 |

## Differential parser (goblin)

- goblin parsed: 182, rejected: 45, panicked: 0
- agreement on values both parsers reported: format 175/175 (100.0%), section count 182/182 (100.0%), entry point 175/175 (100.0%), image base 175/175 (100.0%)

## Diagnostics

| code | files |
|---|---|
| coff.missing-optional-header | 18 |
| dos.mz-missing | 1 |
| dos.pe-offset-too-small | 11 |
| dos.pe-offset-unaligned | 1 |
| dos.truncated | 1 |
| limit.exceeded | 11 |
| optional.too-many-directories | 3 |
| pe.signature-missing | 1 |
| pe.signature-truncated | 1 |
| sections.truncated | 3 |

## Time per file

| median | p95 | max |
|---|---|---|
| 0.32 ms | 51.90 ms | 7175.08 ms |
