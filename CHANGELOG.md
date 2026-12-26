# Changelog

All notable changes to `particle-academy/fancy-audit-log` are recorded here, in
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

**Pre-1.0: breaking changes may land in a MINOR release.** Every one is marked
BREAKING and says what a consumer must do.

## [Unreleased]

## [0.1.0] - 2026-12-25

First version.

### Added

- `AuditLog::audit()`, `approve()` and `correct()`: entries with a server-resolved
  actor, tenant, address and time, in one hash chain per tenant.
- Two settings per event: whether a failed write stops the action, and whether an
  entry outlives a rollback.
- Redaction before the first insert, and a limit on everything an app can send.
- Personal values beside the chain, and `AuditLog::erasePerson()`. `whose` says which
  person a payload value is about.
- A registrant for the data-rights API of `particle-academy/fancy-compliance` 0.2.0
  or later: a person's exports and erasures there include their part of this log.
- Reads that are refused until an `AuditReadPolicy` is bound.
- Verification that also finds erased values that were put back, and entries whose keyed
  check cannot be verified. It names every problem of a chain, the worst first.
- `audit-log:verify`, `audit-log:prune`, and `audit-log:resolve` for an inbox row
  that failed its keyed check.
- Keyed checks, each with a key of its own, on waiting entries, sealed entries, chain
  ends, verification results and the list of erased people.
- Optional listeners for Laravel's sign-in events and for
  `particle-academy/fancy-passkeys`.
