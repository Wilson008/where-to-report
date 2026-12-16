# where-to-report

**Where should a vulnerability in a Python package be reported?**

The answer is often scattered across several places: the `security`
Project-URL label in package metadata, a `SECURITY.md` file in the
repository, GitHub private vulnerability reporting, and `security.txt`
on the project website. These sources are maintained by hand and can
disagree, go stale, or point to channels that no longer work.

This project aims to:

- collect security-contact information for PyPI packages from these
  sources, keyed by [Package URL (PURL)](https://github.com/package-url/purl-spec);
- check the sources for consistency, validity, and staleness, using
  non-intrusive checks only (no test messages are sent to maintainers);
- publish the results as an open, versioned dataset with reproducible
  scripts;
- contribute the results upstream to existing open metadata
  infrastructure (e.g. [ecosyste.ms](https://ecosyste.ms)) rather than
  building a separate silo.

## Status

Early planning. No code or data yet.

## Affiliation

Karlsruhe Institute of Technology (KIT), KASTEL – Institute of
Information Security and Dependability.

## License

Code: [TBD]. Data: [TBD].
