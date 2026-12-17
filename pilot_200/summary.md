# where-to-report pilot: summary

- Run date: 2026-12-16 20:08
- Top-packages list: 2026-12-01 06:58:41
- Seed: 43; packages analysed: 200 of 200
- GitHub token used: True; dnspython: True; DNS ok: True; HTTP ok: True
- Items that could not be checked (network): 0

## Classes

| class | 101-5000 | top100 | total |
|---|---|---|---|
| none | 85 | 12 | 97 |
| pointer-only | 8 | 2 | 10 |
| single | 24 | 6 | 30 |
| consistent | 26 | 29 | 55 |
| partial | 1 | 1 | 2 |
| conflict | 2 | 0 | 2 |
| dead | 4 | 0 | 4 |

> **Results incomplete**: PVR status unknown for 2 packages, 0 items not checked because of network limits. Re-run with a GitHub token on a machine with normal internet access before using the numbers below.

## Pre-registered check

Share of packages with a conflict or a dead channel: **3%** (threshold 10%). Below threshold: rethink the focus (coverage / standard adoption instead of conflicts).

## Other indicators

- Uses well-known `security` label: 0
- Has SECURITY.md: 93
- SECURITY.md without any recognisable channel: 24
- PVR enabled: 78; unknown: 2
- security.txt found: 8
- PVR enabled but not mentioned in SECURITY.md (undocumented): 14
- PVR enabled but no SECURITY.md and no PyPI label (invisible outside GitHub): 13
- SECURITY.md inherited from org-wide .github repo: 39
- No GitHub repo found: 16
- No direct channel at all (none + pointer-only): 107

## Flagged for manual review

- **pydantic** (partial): {"security_md": ["gh-pvr:pydantic/pydantic"], "pvr": ["gh-pvr:pydantic/pydantic"], "security_txt": ["email:security@pydantic.dev"]} 
- **gitpython** (dead): {"security_md": ["gh-pvr:gitpython-developers/gitpython"], "pvr": ["gh-pvr:gitpython-developers/gitpython"]} dead: {"page:github.com/gitpython-developers/gitdb/blob/master/security.md": "policy page returns 404", "page:github.com/gitpython-developers/smmap/blob/master/security.md": "policy page returns 404"}
- **langchain-fireworks** (conflict): {"security_md": ["platform:intigriti.com"], "security_txt": ["email:security@langchain.dev"]} 
- **eth-account** (dead): {"pvr": ["gh-pvr:apeworx/eth-account"]} dead: {"page:github.com/yearn/yearn-security/blob/master/security.md": "policy page returns 404"}
- **jupyter-client** (partial): {"security_md": ["email:security@jupyter.org"], "pvr": ["gh-pvr:jupyter/jupyter_client"], "security_txt": ["email:security@jupyter.org"]} 
- **airbyte-cdk** (dead): {"security_md": ["gh-pvr:airbytehq/airbyte-python-cdk"]} dead: {"gh-pvr:airbytehq/airbyte-python-cdk": "points to GitHub PVR, but PVR is disabled"}
- **eth-rlp** (dead): {} dead: {"page:github.com/yearn/yearn-security/blob/master/security.md": "policy page returns 404"}
- **descope** (conflict): {"pvr": ["gh-pvr:descope/python-sdk"], "security_txt": ["email:security@descope.com"]} 

Note: automatic extraction is heuristic. Check every flagged package by hand before quoting numbers.
