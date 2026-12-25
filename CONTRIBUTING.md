# Contributing to particle-academy/fancy-audit-log (PHP)

Notes for anyone, human or agent, working ON this package's code. How to USE the
package is in [AGENTS.md](./AGENTS.md); what it is, is in [README.md](./README.md).
`CLAUDE.md` is a symlink to this file, so Claude Code reads these notes when it
works in this repo.

This file describes **this repository's code**: its invariants and its traps.
Process rules (release lifecycle, publishing, version policy, backports) live in
the envelope's `RULES.md` and are never copied here.

## Layout

| Where | What |
|---|---|
| `src/EntryBuilder.php` | the only place where a body's fields are decided |
| `src/Redactor.php` | normalise, redact, measure, then take personal values out |
| `src/Entry.php` | the stored body, its hash, its columns and its digests |
| `src/Sealer.php` | gives waiting entries a number and a hash, one chain at a time |
| `src/Verifier.php`, `src/HeadKeys.php` | the walk, and every keyed check |
| `src/Pages.php` | every loop over pages of rows, and the check that it ends |
| `src/Openings.php`, `src/Erasures.php` | what the chains say was opened, and what was erased |
| `src/Owners.php` | which payload values had a named owner, for corrections |
| `src/InboxDesk.php` | what an operator may do about a refused inbox row |
| `src/ErasedPeople.php` | who was erased, so that an entry sealed late is cleared too |
| `src/Pruner.php`, `src/Eraser.php` | the two operations that remove something, each with an entry of its own |
| `src/Reader.php`, `src/AuditQuery.php`, `src/Presenter.php` | reads, all behind the policy |
| `src/Store.php`, `src/InMemoryStore.php` | the storage contract, and one for tests |
| `src/Laravel/` | tables, the two-step write, facade, commands, listeners, registrant |

## Invariants

- **No third-party code.** A new dependency is an approval request, never a
  `require`.
- **The body is a contract, `fancy-audit-log/1`.** Any new, renamed or removed
  key needs a new version, and version 1 must keep verifying. `audit/body` pins it.
- **Hash the stored text, never a re-encoding of it.** `body` is a text column
  because a JSON column may reorder keys.
- **Write the chain row before reading it** (`DatabaseStore::locked()`). On SQLite
  a transaction that reads first cannot wait for its turn to write. The unique key
  on `(chain, seq)` is the net under the lock, not a replacement for it.
- **Rows are read with a lock only when the app's transaction is round ours**
  (`DatabaseStore::current()`). In a transaction of our own, the chain row is written
  first and the snapshot is taken after it, so a plain read is current. A lock taken
  anyway waits in MySQL for every other request that audited and has not committed,
  and one on a row that is not there blocks other tenants. `claim()` and the unique
  keys decide who seals a row, not a lock on reading it.
- **No loop trusts a number in the database.** It can be zero, negative, or text on
  SQLite. Page with `Pages`, begin with null and not with 0, and never write a loop
  that ends only because a number rises.
- **An erasure clears whole entries.** Half of one fails verification until the rest
  is done.
- **Never seal inside the app's transaction.** It would hold the tenant's chain
  until that transaction ends. `Writer` saves to the inbox and seals afterwards.
- **A tenant's chain is locked first and `platform` second,** always. The other
  order can deadlock.
- **Believe no row before its keyed check.** Anybody with the database can write to
  the inbox, so the sealer checks each row and never takes one of the log's own
  entries from there. A new column that the sealer uses belongs in
  `HeadKeys::inboxText()`. A mark on a row, such as `refused` or `resolved_by`,
  proves nothing by itself.
- **One key per use.** Each check derives its key from the application key and the
  name of its use. Check with every listed key, and write with the current one.
- **One bad row must not stop a chain.** It is set aside in the same transaction.
- **Who somebody is comes from `PersonTypes`,** made once at boot. Never read
  `auth.defaults.guard` later: middleware changes it.
- **Never keep the container.** Octane gives each request a copy, so singletons,
  listeners and callbacks ask `Container::getInstance()` when they need it.
- **An erasure notes the person first, then looks for waiting chains, then for the
  person's chains.** In another order, an entry that is being sealed at that
  moment is missed.
- **A new place that calls the store goes through `StoreFailed::guard()`,** or a
  personal value reaches somebody's error tracker.
- **A chain whose end fails its keyed check is not appended to,** pruned or erased
  from. One more entry would write a valid check value over the evidence.
- **Redaction comes before the first insert,** and the inbox counts as one.
- **No payload value in any exception, log line or stack trace.** A query
  exception's message holds the bindings, so only its class and SQL state are
  used, and it is never attached as the previous exception. The facade's write
  methods are written out because `__callStatic` cannot mark an argument
  `#[\SensitiveParameter]`.
- **Columns are for searching.** Reads show the body, and verification compares
  every column with it.
- **A value with an owner of its own holds that owner** (`named:` slots), so the digest
  covers who it is about. `payloadPersonal` then has `{digest, named: true}`.
- **No problem hides another.** A report holds all that was found, and
  `Verifier::seriousness()` decides which one is the verdict. A new problem needs a
  place in that order and a case in `VerdictTest`. One that says nothing about the
  entries after it must not end the walk.
- **The last good position is before the first problem,** the verdict's or not, because
  the next `--since-last` starts there.
- **A decision about an inbox row is made on the row as it is while `platform` is held,**
  not as it was when the command began.
- **An erased value needs an erasure entry that covers that entry and that kind
  of value.** Anything less lets somebody delete an address and call it an erasure.
- **Prune only the oldest unbroken run,** with its entry in the same transaction.
- **A null or empty tenant is refused,** in every read.
- **Wording.** `ClaimsTest` scans the docs, the config and the source for claims
  that the log cannot support.

## Tests

`composer test` uses SQLite. The kernel is built by hand
(`tests/Support/TestApp.php`), without testbench.

- **Conformance** (`tests/fixtures/suites/audit`) is in the format of
  fancy-conformance, so that it can move there. `generate.py` computes every
  answer with Python's standard library and never runs this package. If a case
  fails, the code or the contract is wrong: do not regenerate to make it pass.
  `python3 tests/fixtures/generate.py --check` finds drift.
- **PostgreSQL and MySQL:** set `AUDIT_TEST_DRIVER` (`pgsql` or `mysql`), `_HOST`,
  `_PORT`, `_DATABASE`, `_USERNAME` and `_PASSWORD`. **The tests drop tables,** so
  they refuse any database not named `fancy_audit_log_test_*`. Create one for the
  run and drop it afterwards.
- **Only MySQL shows a mistake with locks or snapshots,** and it runs in CI alone.
  `BusyDatabaseTest` uses two connections and `ConcurrencyTest` several processes; it
  also asks MySQL whether there was a deadlock, because a retry would hide one. Look
  at that job before you trust a change to `DatabaseStore`.
- **`ConcurrencyTest` starts real processes** and allows no retry, so that a
  missing lock cannot hide behind one.
- **`tests/Stubs`** copies the shape of two packages that are not installed.
  fancy-passkeys would bring third-party packages with it. fancy-compliance has no
  release with data rights yet; when it has one, require it for development and
  delete its stubs.

## Changelog

Update `CHANGELOG.md` in the same commit as the change.
