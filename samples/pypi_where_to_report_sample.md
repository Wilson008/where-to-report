# PyPI "where to report" sample (14 packages)

Pilot data collected on 2026-12-16 from four sources per package: Project-URL labels in PyPI metadata, SECURITY.md (repository or organisation-wide `.github` repository), GitHub private vulnerability reporting (PVR) status via the GitHub API, and `/.well-known/security.txt` on the PyPI homepage host. Checks were non-intrusive (no messages sent).

Packages were selected from a random sample of 200 popular PyPI packages to show the main patterns. Extraction is automated and heuristic, and the notes are our reading of that output. For the two disagreement cases (codecov-cli, langchain-fireworks), the SECURITY.md files were re-checked by hand on 2026-12-17. None of the 200 packages used the new `security` Project-URL label.

## requests — consistent
- PURL: `pkg:pypi/requests` · PyPI: https://pypi.org/project/requests/
- Repository: https://github.com/psf/requests
- SECURITY.md: https://github.com/psf/requests/blob/HEAD/.github/SECURITY.md
- GitHub PVR enabled: yes (https://github.com/psf/requests/security/advisories/new)
- Channels found: `{"security_md": ["email:python-maint@redhat.com", "gh-pvr:psf/requests"], "pvr": ["gh-pvr:psf/requests"]}`
- Note: SECURITY.md designates GitHub private vulnerability reporting (PVR); PVR is enabled.

## click — consistent; org-wide policy
- PURL: `pkg:pypi/click` · PyPI: https://pypi.org/project/click/
- Repository: https://github.com/pallets/click
- SECURITY.md (inherited from org): https://github.com/pallets/.github/blob/HEAD/SECURITY.md
- GitHub PVR enabled: yes (https://github.com/pallets/click/security/advisories/new)
- Channels found: `{"security_md": ["email:security@palletsprojects.com", "gh-pvr:pallets/click"], "pvr": ["gh-pvr:pallets/click"]}`
- Note: SECURITY.md is inherited from the pallets/.github repository; it lists an e-mail and PVR, and PVR is enabled.

## aiohttp — consistent; org-wide policy
- PURL: `pkg:pypi/aiohttp` · PyPI: https://pypi.org/project/aiohttp/
- Repository: https://github.com/aio-libs/aiohttp
- SECURITY.md (inherited from org): https://github.com/aio-libs/.github/blob/HEAD/SECURITY.md
- GitHub PVR enabled: yes (https://github.com/aio-libs/aiohttp/security/advisories/new)
- Channels found: `{"security_md": ["email:aio-libs-sec@sambull.org", "email:andrew.svetlov+aio-libs-security@gmail.com", "email:security@aio-libs.org", "email:wk+aio-libs-security@sydorenko.org.ua", "gh-pvr:aio-libs/aiohttp"], "pvr": ["gh-pvr:aio-libs/aiohttp"]}`
- Note: SECURITY.md is inherited from aio-libs/.github and lists several e-mail addresses plus PVR; PVR is enabled.

## python-dateutil — PVR only (not visible in docs or metadata)
- PURL: `pkg:pypi/python-dateutil` · PyPI: https://pypi.org/project/python-dateutil/
- Repository: https://github.com/dateutil/dateutil
- GitHub PVR enabled: yes (https://github.com/dateutil/dateutil/security/advisories/new)
- Channels found: `{"pvr": ["gh-pvr:dateutil/dateutil"]}`
- Note: No SECURITY.md and no security link in PyPI metadata; the only channel is PVR, which is only discoverable via the GitHub UI/API.

## h11 — PVR only (not visible in docs or metadata)
- PURL: `pkg:pypi/h11` · PyPI: https://pypi.org/project/h11/
- Repository: https://github.com/python-hyper/h11
- GitHub PVR enabled: yes (https://github.com/python-hyper/h11/security/advisories/new)
- Channels found: `{"pvr": ["gh-pvr:python-hyper/h11"]}`
- Note: Same pattern as python-dateutil.

## pyparsing — PVR enabled but not mentioned in SECURITY.md
- PURL: `pkg:pypi/pyparsing` · PyPI: https://pypi.org/project/pyparsing/
- Repository: https://github.com/pyparsing/pyparsing
- SECURITY.md: https://github.com/pyparsing/pyparsing/blob/HEAD/.github/SECURITY.md
- GitHub PVR enabled: yes (https://github.com/pyparsing/pyparsing/security/advisories/new)
- Channels found: `{"security_md": ["platform:tidelift.com"], "pvr": ["gh-pvr:pyparsing/pyparsing"]}`
- Note: SECURITY.md points to Tidelift only; PVR is also enabled. Both channels appear valid.

## python-dotenv — PVR enabled but not mentioned in SECURITY.md
- PURL: `pkg:pypi/python-dotenv` · PyPI: https://pypi.org/project/python-dotenv/
- Repository: https://github.com/theskumar/python-dotenv
- SECURITY.md: https://github.com/theskumar/python-dotenv/blob/HEAD/.github/SECURITY.md
- GitHub PVR enabled: yes (https://github.com/theskumar/python-dotenv/security/advisories/new)
- Channels found: `{"security_md": ["email:python-dotenv@saurabh-kumar.com"], "pvr": ["gh-pvr:theskumar/python-dotenv"]}`
- Note: SECURITY.md gives an e-mail address only; PVR is also enabled.

## pydantic — different channels, both plausible
- PURL: `pkg:pypi/pydantic` · PyPI: https://pypi.org/project/pydantic/
- Repository: https://github.com/pydantic/pydantic
- SECURITY.md: https://github.com/pydantic/pydantic/blob/HEAD/SECURITY.md
- GitHub PVR enabled: yes (https://github.com/pydantic/pydantic/security/advisories/new)
- security.txt: https://pydantic.dev/.well-known/security.txt
- Channels found: `{"security_md": ["gh-pvr:pydantic/pydantic"], "pvr": ["gh-pvr:pydantic/pydantic"], "security_txt": ["email:security@pydantic.dev"]}`
- Note: SECURITY.md designates PVR; security.txt on pydantic.dev gives an e-mail address.

## codecov-cli — sources disagree
- PURL: `pkg:pypi/codecov-cli` · PyPI: https://pypi.org/project/codecov-cli/
- Repository: https://github.com/codecov/codecov-cli
- SECURITY.md (inherited from org): https://github.com/codecov/.github/blob/HEAD/SECURITY.md
- GitHub PVR enabled: no
- security.txt: https://about.codecov.io/.well-known/security.txt
- Channels found: `{"security_md": ["email:security@codecov.io"], "security_txt": ["email:trust@harness.io"]}`
- Note: Org-wide SECURITY.md (codecov/.github) says to e-mail security@codecov.io and refers to codecov.io/.well-known/security.txt; the security.txt found on the PyPI homepage host (about.codecov.io) lists trust@harness.io. The security.txt was observed on 2026-12-16 and not re-checked.

## langchain-fireworks — sources disagree
- PURL: `pkg:pypi/langchain-fireworks` · PyPI: https://pypi.org/project/langchain-fireworks/
- Repository: https://github.com/langchain-ai/langchain
- SECURITY.md (inherited from org): https://github.com/langchain-ai/.github/blob/HEAD/SECURITY.md
- GitHub PVR enabled: no
- security.txt: https://docs.langchain.com/.well-known/security.txt
- Channels found: `{"security_md": ["platform:intigriti.com"], "security_txt": ["email:security@langchain.dev"]}`
- Note: Org-wide SECURITY.md (langchain-ai/.github) points to Intigriti VDP programmes; security.txt on docs.langchain.com lists security@langchain.dev.

## eth-rlp — policy delegated to another organisation
- PURL: `pkg:pypi/eth-rlp` · PyPI: https://pypi.org/project/eth-rlp/
- Repository: https://github.com/ApeWorX/eth-rlp
- SECURITY.md (inherited from org): https://github.com/ApeWorX/.github/blob/HEAD/SECURITY.md
- GitHub PVR enabled: no
- Channels found: `{}`
- Note: Org-wide SECURITY.md (ApeWorX/.github) contains no channel itself and points to the security policy of another organisation's repository (yearn/yearn-security). PVR is not enabled on ApeWorX/eth-rlp. Whether the yearn policy applies to this package is unclear.

## python-socketio — SECURITY.md on a non-GitHub forge; host security.txt is the forge's
- PURL: `pkg:pypi/python-socketio` · PyPI: https://pypi.org/project/python-socketio/
- Repository: https://code.miguelgrinberg.com/miguelgrinberg/python-socketio (GitHub mirror: https://github.com/miguelgrinberg/python-socketio)
- SECURITY.md: https://code.miguelgrinberg.com/miguelgrinberg/python-socketio/src/branch/main/SECURITY.md
- security.txt (forge host): https://code.miguelgrinberg.com/.well-known/security.txt
- Note: The project moved from GitHub to a self-hosted Forgejo instance (code.miguelgrinberg.com); PyPI metadata points only there, and GitHub (github.com/miguelgrinberg/python-socketio) is now a mirror. The project's SECURITY.md asks reporters to e-mail the maintainer directly (address given in the file). The security.txt on the forge host lists security@forgejo.org, i.e. the forge software, not the project. Our pilot only looked for SECURITY.md on GitHub, so it missed the project's policy and would have attributed the forge contact to the package; checked by hand on 2026-12-17.

## azure-mgmt-datafactory — pointer to vendor process; monorepo
- PURL: `pkg:pypi/azure-mgmt-datafactory` · PyPI: https://pypi.org/project/azure-mgmt-datafactory/
- Repository: https://github.com/Azure/azure-sdk-for-python
- SECURITY.md: https://github.com/Azure/azure-sdk-for-python/blob/HEAD/SECURITY.md
- GitHub PVR enabled: no
- Channels found: `{}`
- Note: One of many packages from Azure/azure-sdk-for-python; SECURITY.md points to the Microsoft MSRC reporting page.

## greenlet — no channel found
- PURL: `pkg:pypi/greenlet` · PyPI: https://pypi.org/project/greenlet/
- Repository: https://github.com/python-greenlet/greenlet
- GitHub PVR enabled: no
- Channels found: `{}`
- Note: No security label in PyPI metadata, no SECURITY.md (repo or org), PVR not enabled, no security.txt.

A CSV with the same fields is attached.