# Experiment summary

- dataset: `corkami`
- directory: `corpus/corkami\PE/bin`
- date (UTC): 2026-12-04
- files: 231
- bytes: 70526797 (67.26 MiB)
- wall time: 50.63 s (4.6 files/s, 1.3 MiB/s)
- panics: 0
- corkami commit: `6d277c83efdceb6916ee8c6efe6ff0639cc6193f`

## Parse status

| status | files |
|---|---|
| complete | 200 |
| failed | 4 |
| partial | 27 |

Parse failures: d_nonnull.dll, d_tiny.dll, dosZMXP.exe, exe2pe.exe

## Security score

| level | files |
|---|---|
| clean | 3 |
| critical | 2 |
| high | 5 |
| low | 207 |
| suspicious | 10 |

## Findings

| rule | findings | files |
|---|---|---|
| PE-CERT-001 | 8 | 5 |
| PE-COFF-001 | 24 | 24 |
| PE-DBG-001 | 5 | 5 |
| PE-ENT-001 | 1 | 1 |
| PE-EXP-001 | 4 | 4 |
| PE-EXP-003 | 1 | 1 |
| PE-IMP-001 | 11 | 11 |
| PE-IMP-002 | 1 | 1 |
| PE-IMP-003 | 41 | 11 |
| PE-IMP-004 | 20 | 20 |
| PE-OPT-002 | 18 | 18 |
| PE-OPT-003 | 191 | 191 |
| PE-OPT-004 | 2 | 2 |
| PE-OPT-005 | 1 | 1 |
| PE-OPT-006 | 21 | 21 |
| PE-OPT-008 | 6 | 6 |
| PE-OPT-013 | 3 | 3 |
| PE-OVL-001 | 30 | 30 |
| PE-OVL-003 | 3 | 3 |
| PE-OVL-005 | 1 | 1 |
| PE-OVL-006 | 2 | 2 |
| PE-RES-001 | 3 | 3 |
| PE-RICH-001 | 1 | 1 |
| PE-RICH-003 | 1 | 1 |
| PE-SEC-001 | 100 | 3 |
| PE-SEC-002 | 4102 | 7 |
| PE-SEC-005 | 4424 | 2 |
| PE-SEC-007 | 8509 | 198 |
| PE-SEC-012 | 4103 | 7 |
| PE-TLS-001 | 17 | 17 |
| PE-TLS-002 | 5 | 5 |

Files with a structural finding: 230; with an entropy finding: 1.

## Corkami recall

- file recall: 54/54 (100.0%)
- expectation recall: 58/58 (100.0%)

| category | expected | matched | recall |
|---|---|---|---|
| COFF | 12 | 12 | 100% |
| EXP | 1 | 1 | 100% |
| IMP | 6 | 6 | 100% |
| OPT | 14 | 14 | 100% |
| OVL | 4 | 4 | 100% |
| RES | 1 | 1 | 100% |
| SEC | 7 | 7 | 100% |
| TLS | 13 | 13 | 100% |

| rule | expected | matched | observed |
|---|---|---|---|
| PE-COFF-001 | 12 | 12 | 24 |
| PE-EXP-003 | 1 | 1 | 1 |
| PE-IMP-001 | 1 | 1 | 11 |
| PE-IMP-002 | 1 | 1 | 1 |
| PE-IMP-003 | 2 | 2 | 41 |
| PE-IMP-004 | 2 | 2 | 20 |
| PE-OPT-003 | 9 | 9 | 191 |
| PE-OPT-004 | 1 | 1 | 2 |
| PE-OPT-006 | 4 | 4 | 21 |
| PE-OVL-001 | 4 | 4 | 30 |
| PE-RES-001 | 1 | 1 | 3 |
| PE-SEC-001 | 1 | 1 | 100 |
| PE-SEC-002 | 1 | 1 | 4102 |
| PE-SEC-012 | 5 | 5 | 4103 |
| PE-TLS-001 | 12 | 12 | 17 |
| PE-TLS-002 | 1 | 1 | 5 |

## Differential parser (goblin)

- goblin parsed: 185, rejected: 46, panicked: 0
- agreement on shared parses: format 178/185 (96.2%), section count 185/185 (100.0%), entry point 178/185 (96.2%), image base 178/185 (96.2%)

## Diagnostics

| code | files |
|---|---|
| coff.missing-optional-header | 19 |
| dos.mz-missing | 1 |
| dos.pe-offset-too-small | 12 |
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
| 0.52 ms | 83.58 ms | 11421.33 ms |
