# Changelog

All notable changes to panscrub are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and panscrub uses
[Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-07-11

### Added
- **Level 2 anonymization** (`--level 2`): prefix-preserving (Crypto-PAn
  style) IPv4/IPv6 anonymization that retains subnet structure, consistent
  FQDN mapping (`exampleN.com`, shared real domains stay grouped), and device
  hostname replacement (`device-N`). Attribute values (PAN-OS object `@name`)
  are anonymized with the same mapping to preserve references.
- **Reversible mapping sidecar** (`--map`, default
  `<source>.panscrub-map.json`): records every substitution plus the
  anonymization keys, enabling deterministic re-runs and `--restore`.
- **`--restore`**: translate anonymized values (e.g. in AI advice) back to
  the real network using the mapping file.
- **`--check` auditor**: content-based scan of the sanitized output for
  residual secret-shaped values (PEM private keys, unix password hashes,
  PAN-OS `-AQ==` encrypted markers, URL-embedded credentials, high-entropy
  blobs) across element text, tail text, attributes, and comments. Exits 2
  when anything is flagged.
- Content-based Level 1 stripping of PAN-OS field-encrypted values (`-AQ==`)
  and URL userinfo (`scheme://user:pass@`) wherever they appear — element
  text, tails, or attributes — regardless of tag name.
- Ruleset additions validated against a real snapshot: `wmi-password`,
  `uninstall-password`, `agent-user-override-key`.
- Zero-redaction warning, uniform `__PANSCRUB_REDACTED__` token, idempotent
  re-runs, `python -m panscrub`, Level 2 API exported from the package root.

### Fixed
- XML comments and processing instructions are dropped (they can hide
  secrets and were invisible to the tag-driven strip).
- Domains embedded in object names (`fqdn-1.2.3.4`, trailing `.2026` labels,
  wildcards) are anonymized even when the domain appears nowhere else.
- Fake domain/hostname collision guards protect `--restore` integrity.
- Mapping files are written with owner-only permissions on POSIX.

### Changed
- Minimum supported Python is 3.10 (3.9 is end-of-life).

## [0.1.0] - 2026-06-18

### Added
- Initial release: Level 1 secret stripping via an auditable tag-name
  ruleset (password hashes, pre-shared keys, private keys, SNMP community
  strings, AAA secrets, and more), `click` CLI, redaction report.
