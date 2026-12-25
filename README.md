# fancy-audit-log (PHP)

`particle-academy/fancy-audit-log`: an append-only record of security and
business events for PHP and Laravel. Who did what, to what, for which tenant,
and whether it worked.

- **One hash chain per tenant.** Changing, removing or reordering a stored entry
  is found by verification, which you schedule.
- **Personal values can be erased.** They are kept beside the chain, which holds
  only salted digests. Clearing them leaves the chain valid.
- **Reads are refused until you say who may read.**
- **Agents are named as agents,** with the person or account they act for. Only
  a person can approve.

Standard library and [`particle-academy/fancy-hash-chain`](https://github.com/Particle-Academy/fancy-hash-chain).
No third-party code.

<!-- fancy-agents-note:start -->
> **For agents.** The Fancy MCP catalog server is at
> `https://ui.particle.academy/mcp` (streamable HTTP, no API key; MCP id `fancy-ui`),
> with install commands and docs for the kit's released packages. How an agent
> installs and uses this package is in [AGENTS.md](https://github.com/Particle-Academy/fancy-audit-log/blob/main/AGENTS.md).
<!-- fancy-agents-note:end -->

## Install

PHP 8.4 and Laravel 13.

```bash
composer require particle-academy/fancy-audit-log
php artisan migrate
```

Optional: `php artisan vendor:publish --tag=fancy-audit-log-config`.

## Record something

```php
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Subject;

DB::transaction(function () use ($invoice) {
    $invoice->void();
    AuditLog::audit('invoice.voided', Subject::of('invoice', $invoice->id), ['reason' => 'Duplicate']);
});
```

Call it inside the transaction, or before the action. Then the entry and the
action are saved together, or neither is. After the action has been committed, a
failed entry can no longer undo it.

`audit()` returns the entry's id. There is no argument for the actor, tenant,
address or time: those come from your app, never from the caller. There is no
update and no delete. A mistake is corrected with a new entry:

```php
AuditLog::correct($entryId, ['amount' => 90]);
```

## Say who acts, and for which tenant

By default the actor is the signed-in user, and entries go to the `unassigned`
chain until you bind a tenant resolver. An app without tenants sets
`fancy-audit-log.tenancy.enabled` to `false`.

```php
use FancyAuditLog\Actor;
use FancyAuditLog\ActorResolver;
use FancyAuditLog\TenantResolver;

$this->app->bind(TenantResolver::class, CurrentTeam::class);   // resolve(): string|int|null
$this->app->bind(ActorResolver::class, CurrentActor::class);   // resolve(): Actor

Actor::person('user', $user->id, $user->name);
Actor::agent('billing-agent', Actor::person('user', $user->id));
Actor::system('nightly-import');
```

If a resolver throws, the entry is still written, as `unknown` or `unassigned`,
and the error is reported. Give an agent credentials of its own: an agent that
drives a person's browser session is, to your server, that person.

## Approvals

```php
$approval = AuditLog::approve('invoice.voided', Subject::of('invoice', 981));   // by a person

AuditLog::audit('invoice.voided', Subject::of('invoice', 981), approval: $approval);   // by the agent
```

The link is recorded as `verified` only if that entry is an approval by a
person, earlier in the same tenant, for the same event and subject. Any other
link is recorded as `rejected`, with the reason. The entry records what was
approved. **It does not stop the action:** check permission before you act.

## Let somebody read it

Every read is refused until you bind a policy:

```php
use FancyAuditLog\AuditReadPolicy;

$this->app->bind(AuditReadPolicy::class, TeamAuditPolicy::class);
// canReadTenant(Actor $reader, string $tenant): bool
// canReadAcrossTenants(Actor $reader): bool

$log = AuditLog::forTenant($team->id)->event('invoice.voided');
$page = $log->page($request->query('cursor'));   // entries, newest first, and nextCursor
$status = $log->verification();                  // what may be said about the chain
```

Other filters: `act`, `actor`, `actorKind`, `subject`, `outcome`, `from`,
`until`, `perPage`. `AuditLog::unassigned()` and `AuditLog::acrossTenants()`
need the second permission. An empty tenant is refused, never read as all of them.

**Treat everything in an entry as untrusted text.** It was typed by users and
agents. Escape it, and show hidden characters instead of printing them.

## Schedule the verification

```php
Schedule::command('audit-log:verify --since-last')->hourly();
Schedule::command('audit-log:verify')->weekly();
```

**An app that never runs it has an ordered log and nothing more.** The command
exits non-zero on any problem, and names the first one in each chain. The quick
run does not recheck older entries, so keep the full one as well. Until a run has
finished, `verification()` says "Not verified".

### What it shows, and what it does not

- It finds an entry that was changed, removed, reordered or cut from the end by
  somebody who can write to the database but does not have your application key.
- It does not find an older copy of a whole chain put back together with its
  matching row in `audit_log_chains`. Nor does it find that all four tables were
  emptied. For both, copy the head hash that the command prints to another system.
- Somebody with the database **and** the application key can rewrite the log.
- An entry says what your app reported. The chain says nothing about whether that
  was true.
- Between the commit and the sealing just after it, an entry is saved but not yet
  in the chain. The command reports how many wait.

Rotating `APP_KEY` is fine as long as the old key stays in `APP_PREVIOUS_KEYS`.
Without it, every chain fails verification and new entries wait.

## When an entry cannot be saved, or the action rolls back

| Setting | Default | Other choice |
|---|---|---|
| `on_failure` | `fail`: throws, so the action fails too | `report`: the action goes on; your exception handler, an optional log channel and an `EntryNotSaved` event hear about it |
| `on_rollback` | `with_action`: goes with the action | `keep`: stays, for refused and failed attempts |

Both take a default and a list of event names or patterns such as
`permission.*`. A kept entry written inside an open transaction cannot know
whether that will commit, so `succeeded` is stored as `attempted`.

**On SQLite** only one connection can write at a time, so kept entries wait in
memory until the transaction ends. A crash in between loses them. `keep` with
`fail` is refused there.

**In a test suite** that wraps each test in a transaction, set
`FANCY_AUDIT_LOG_KEEP_ON_MAIN=true`. Never set it in production.

## Secrets and personal data

Secrets are replaced by `[redacted]` before the first insert, by key name
(`password`, `token`, `api_key` and others, anywhere in the key) and by a few
known value shapes. **It misses a secret written inside ordinary text,** so do
not log free text that may hold one. `redaction.not_secret` lists keys that only
look secret, such as `token_count`. Bind a `FancyAuditLog\RedactionRule` for a
rule of your own.

These are kept beside the chain and can be erased: people as actors and
subjects, IP addresses, user agents, and payload values under keys such as
`email`, `name` or `phone`. Add your own keys to `redaction.personal_keys`. **A
name written in ordinary text is not found, and cannot be erased from the
chain.** The entry id, the event, the tenant id and the subject type cannot be
erased either.

The IP address is the one Laravel reports. Behind a proxy it is right only when
trusted proxies are set. Both `network` values can be switched off.

### Erasure

```php
AuditLog::erasePerson('user', $user->id);
```

This clears the person's values and salts from every tenant's chain, and adds an
entry that says which were cleared. It never names the person. With
`particle-academy/fancy-compliance` installed, the log joins its exports and
deletions by itself, once that package has a release with data rights.

- A keyed pseudonym stays, so the log still shows that one erased person did
  several things. That may count as personal data. Set `erasure.pseudonym` to
  `false` to keep nothing.
- A value nobody owns, such as the IP address of a failed sign-in to an unknown
  account, leaves only by pruning.
- **Backups still hold what was erased.** So may free pages of a SQLite file.
- A listener of your own that audits `ErasureExecuted` is handed the real
  person. Record the pseudonym from that event instead.

Whether this meets a law that applies to you is a question for your lawyer.

## Pruning

Off until you set `prune.days` (or `prune.tenants`) and schedule it:

```php
Schedule::command('audit-log:prune')->daily();
```

It removes only the oldest unbroken run, after adding an entry that says what
went. A chain that fails verification is not pruned. `--dry-run` says what would go.

## Optional listeners

`listeners.auth` records Laravel's sign-in events, and `listeners.passkeys` those
of `particle-academy/fancy-passkeys`. Both are off by default. They never stop a
sign-in, and never record what was typed. A failed sign-in names the account as
the subject, and an unknown actor. A passkey sign-in gives two entries, so count
`auth.signed_in`. A sign-in usually happens before a tenant is known, so these
entries are often `unassigned`.

## Limits

Every limit is a setting under `limits`, and a zero or negative one is refused at
boot. A payload over a limit is replaced by a marker that says why, and the entry
is still written.

## Licence

MIT.
