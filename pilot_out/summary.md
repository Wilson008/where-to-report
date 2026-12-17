# where-to-report pilot: summary

- Run date: 2026-12-16 19:52
- Top-packages list: 2026-12-01 06:58:41
- Seed: 42; packages analysed: 50 of 50
- GitHub token used: True; dnspython: True; DNS ok: True; HTTP ok: True
- Items that could not be checked (network): 0

## Classes

| class | 101-5000 | top100 | total |
|---|---|---|---|
| none | 12 | 8 | 20 |
| pointer-only | 3 | 1 | 4 |
| single | 6 | 4 | 10 |
| consistent | 0 | 12 | 12 |
| partial | 0 | 0 | 0 |
| conflict | 3 | 0 | 3 |
| dead | 1 | 0 | 1 |

## Pre-registered check

Share of packages with a conflict or a dead channel: **8%** (threshold 10%). Below threshold: rethink the focus (coverage / standard adoption instead of conflicts).

## Other indicators

- Uses well-known `security` label: 0
- Has SECURITY.md: 26
- SECURITY.md without any recognisable channel: 5
- PVR enabled: 19; unknown: 0
- security.txt found: 1

## Flagged for manual review

- **django-axes** (conflict): {"security_md": ["email:django-commons-admin@googlegroups.com"], "pvr": ["gh-pvr:django-commons/django-axes"]} 
- **dagster-pandas** (dead): {"security_md": ["email:security@dagsterlabs.com", "email:trustcenter@dagsterlabs.com", "gh-pvr:dagster-io/dagster"]} dead: {"gh-pvr:dagster-io/dagster": "points to GitHub PVR, but PVR is disabled"}
- **codecov-cli** (conflict): {"security_md": ["email:security@codecov.io"], "security_txt": ["email:trust@harness.io"]} 
- **opentelemetry-instrumentation-openai-agents** (conflict): {"security_md": ["email:security@traceloop.com", "email:security@traceloop.dev"], "pvr": ["gh-pvr:traceloop/openllmetry"]} 

Note: automatic extraction is heuristic. Check every flagged package by hand before quoting numbers.
