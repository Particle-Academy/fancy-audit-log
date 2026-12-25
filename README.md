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

Optional: `php artisan vendor:publish --tag=fancy-audit-log-config`. The
migrations run from the package and are not published.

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

### Whose value is it?

A personal value in the payload, such as `email`, belongs to somebody. When the
subject is a person, it goes with the subject. Otherwise the log cannot know, so
say it when the value is about anybody but the subject:

```php
AuditLog::audit('invite.sent', Subject::of('invoice', 981), ['email' => $guest->email, 'note' => 'Prefers email'],
    whose: ['email' => $guest, 'note' => $guest]);   // a path in the payload => a Subject or a model
```

Such a value is exported and erased with that person, whatever its key is called.
A path without a value of its own is refused, and so is an owner whose type is not
a kind of person.

Dots join the keys of a path, and `guests.0` is the first item of a list. A dot that
is part of a key gets a backslash: `'guest\.note'` is the key `guest.note`.

**A correction needs the owner again.** When it gives a new value for a path that had
a named owner, `correct()` is refused unless `whose` names one for it.

**When you say nothing and the subject is not a person,** the value is erased with
whoever acted. It is left out of that person's export, because it may be about
somebody else: the export names it under `leftOut`, with the reason. It is not
found when that other person is erased.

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

**One word per kind of person.** The users behind your default guard are `user`.
Those of any other auth provider go by the provider's name, such as `admins`,
because user 1 and admin 1 are two people. This is settled when the app boots, so
the `auth:admin` middleware does not change it. Only the exact class counts: when
`Admin extends User` and has no provider of its own, it goes by its class name.
If both share one table, say so:
`'person_types' => ['user', App\Models\Admin::class => 'user']`. An API-only app
whose default guard has no provider names one in `user_provider`. When nothing
says who somebody is, the entry says `unknown` and you hear about it.

If a resolver throws, the entry is still written, as `unknown` or `unassigned`,
and the error is reported. Give an agent credentials of its own: an agent that
drives a person's browser session is, to your server, that person.

## Approvals

```php
$approval = AuditLog::approve('invoice.voided', Subject::of('invoice', 981));   // by a person

AuditLog::audit('invoice.voided', Subject::of('invoice', 981), approval: $approval);   // by the agent
```

The link is recorded as `verified` only if that entry is an approval by a
person, sealed earlier in the same tenant by this package and not changed since,
for the same event and subject. Any other link is recorded as `rejected`, with the reason. The entry records what was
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
exits non-zero on any problem. For each chain it names the worst one first, and then
the others it found. The quick
run does not recheck older entries, so keep the full one as well. Until a run has
finished, `verification()` says "Not verified".

**After a failure, only a full run that passes counts.** The quick run starts from
the last result, which is kept in the database with a keyed check. Somebody who
writes to the database cannot make up a result, but can put back an older one that
was really given.

`not_verifiable` means that the keyed check of an entry is not good. Either a key was
removed from `APP_PREVIOUS_KEYS`, or the check was changed. List the key and run it
again. It is the mildest problem, so when a full run names it first, everything else
about that chain is good.

It also exits non-zero when waiting entries could not be sealed, when one has
waited longer than `limits.waiting_minutes`, and when the inbox holds a row that
this package did not write. `--tenant` always checks the package's own `platform`
chain as well, because that chain is what shows that a tenant's was deleted.

### What it shows, and what it does not

**Somebody who can write to your database, but does not have the application key:**

| They can | And you find out |
|---|---|
| change, remove, reorder or cut off sealed entries, or move the pruning point | yes, verification fails |
| add an entry, an approval, an erasure or a pruning record, to the chain or to the inbox | yes. One in the inbox is refused, never sealed. An approval they made is recorded as `rejected` |
| change an entry that still waits in the inbox | yes, it is refused |
| change, add, swap or clear personal values, or refile an erased one | yes, verification fails |
| put back values that were erased, by hand or from a backup of the table | yes, by a **full** run: `erasure_undone`. `--since-last` sees it only for entries since its last result |
| spoil the keyed check of a sealed entry | yes, `not_verifiable` |
| delete one chain, or `platform`, or both | yes, as long as another chain is left |
| **delete an entry that still waits in the inbox** | **no** |
| **give waiting entries another order by changing their numbers** | **no.** Each keeps its own time |
| **put back an older verification result of the same chain** | **no,** and `--since-last` then starts from it. A full run does not use it |
| **put back an older copy of a chain together with its row in `audit_log_chains`** | **no** |
| **delete every chain, or empty all the tables** | **no,** except that the command then says there are no chains |
| **put back a copy of an inbox row whose entry was pruned since** | **no.** It is sealed again, with its old time |
| delete or spoil rows of `audit_log_erased` | **no.** An entry of an erased person that is sealed late then keeps its values |
| read everything in it, and stop the log from working | reading, no. A log that stopped, yes |

For the older copy and for the deleted tables, copy the head hashes that the
command prints to another system, and compare them.

**Somebody who has the application key as well can forge anything,** and nothing
here will show it. That includes your app itself, and whoever runs code in it.

- An entry says what your app reported. The chain says nothing about whether that
  was true.
- Between the commit and the sealing just after it, an entry is saved but not yet
  in the chain. The command reports how many wait.

### Changing the application key

**Keep every old key in `APP_PREVIOUS_KEYS` for as long as you keep the log.** The
`platform` chain is never pruned, and its entries stay sealed under the key of their
time. Entries are not sealed again under a new key.

If you drop a key anyway:

- `platform`, and every other chain with an entry sealed under it, fails with
  `not_verifiable`. Pruning stops for such a chain.
- A chain that got nothing new since the key changed fails with `head_mismatch`, as if
  it had been changed, and takes no new entries: they wait. While that chain is
  `platform`, no new tenant can begin.
- Entries that waited under it are refused, and approvals sealed under it are rejected.

List the key again and all of this is over. A refused entry is put back with
`audit-log:resolve`. A key that is not valid stops the log, and is not skipped. If a
key leaked, listing it here still lets whoever has it forge entries.

**Restart all web and queue processes together.** One that still knows only the old
key refuses good entries written under the new one. Nothing is lost: when all of
them run with both keys, `audit-log:resolve` puts such a row back, and it is sealed.

### When it refuses an inbox row

A row that fails its check is set aside, and the entries after it are sealed as
usual. Your exception handler hears about it, and `audit-log:verify` fails and
names the row until somebody deals with it:

1. Look at that row in `audit_log_inbox`, and take a copy of it.
2. Find out who wrote it. If the reason is a missing previous key, list the key.
3. Run `php artisan audit-log:resolve 17`. A row that is good after all is put
   back and sealed. For any other, the decision and the row's SHA-256 are recorded
   on the `platform` chain, and the row stays. `--delete` removes it as well.

**As long as the row stays, every erasure is reported as incomplete,** because the
row may name the person. Keep it only while you look into it, then run the command
again with `--delete`. For a number below zero, copy the command as
`audit-log:verify` prints it.

No option seals a row that fails its check.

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
`email`, `name`, `client_ip` or `phones`. Add your own keys to `redaction.personal_keys`. **A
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
entry that says which were cleared. It never names the person.

**It throws `ErasureIncomplete` when any chain could not be cleared.** What could
be cleared is gone by then, and the exception names the chains that are left. Fix
the cause and run it again: it is safe to repeat. A refused inbox row also makes
an erasure incomplete, because nobody can say whose values it holds.

**After you restore a backup,** erase again everybody who was erased since it was
made. A full `audit-log:verify` reports `erasure_undone` until that is done, if the
entries about those erasures are still there. Restored together with their chain,
nothing shows it, so keep your own list of erasures.

Call it outside a long transaction. Inside one, it holds the chains it clears until
that commits, and looks once more afterwards.

An entry that was written before the erasure but committed after it is cleared
when it is sealed. For that, the log keeps a keyed hash of each erased person and
the time, and no name or id. It goes by the time on the entry, so servers whose
clocks differ can miss one. What the person does later is recorded under their
name again.

**`particle-academy/fancy-compliance` 0.1.2 has no data-rights API,** so installing
it changes nothing here. The export of a person's entries needs a release that has
one: the log then joins its exports and deletions by itself. Until then there is no
ready-made export, and you call `erasePerson()` yourself.

- A keyed pseudonym stays, so the log still shows that one erased person did
  several things. That may count as personal data, and so may the keyed hash above. Set `erasure.pseudonym` to
  `false` to keep no pseudonym.
- A value nobody owns leaves only by pruning. The IP address and user agent of
  **every** failed sign-in are such values, also when the account is known: whoever
  tried it may not be its owner.
- The entry about an erasure holds a hash made from the pseudonym, so a changed
  pseudonym is found. Give fancy-compliance a random one, not one that can be guessed.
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
went. A chain that fails verification is not pruned, and that includes a refused
inbox row nobody dealt with. `--dry-run` says what would go.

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
