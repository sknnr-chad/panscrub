# Security Policy

panscrub is a sanitization tool: people rely on its output being safe to
share. That makes **leak-class bugs — any input where a secret or real
identifier survives sanitization — the highest-severity issue class**, treated
with the same urgency as remote-code-execution would be elsewhere.

## Reporting a vulnerability

Please **do not open a public issue for leak-class bugs**. Instead:

- Use GitHub's private vulnerability reporting on this repository
  (*Security → Report a vulnerability*), or
- Email the maintainer directly (address in `pyproject.toml`).

When reporting, include the **element/attribute path and tag name** where the
value survived — **never the actual secret value**. A minimal synthetic XML
snippet that reproduces the miss is ideal.

You should receive an acknowledgement within a few days. Confirmed leaks will
be fixed with priority, credited (if desired) in the changelog, and released
promptly.

## Scope notes

- False positives in `--check` (flagging non-secrets) are ordinary bugs —
  public issues are fine.
- Known, documented limitations (see README) are accepted risks, but reports
  that show a documented limitation is worse than described are welcome.
- The mapping sidecar (`*.panscrub-map.json`) is sensitive by design; issues
  about its handling (permissions, accidental disclosure vectors) qualify as
  security reports.

## Supported versions

Only the latest release receives security fixes.
