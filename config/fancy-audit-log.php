<?php

declare(strict_types=1);

return [

    /*
    | The database connection the log is kept on. Null is the default one. It
    | must be the connection your business transactions use: only then can an
    | entry and the action it records commit, or fail, together.
    */
    'connection' => env('FANCY_AUDIT_LOG_CONNECTION'),

    /*
    | One hash chain per tenant. Bind FancyAuditLog\TenantResolver to say which
    | tenant the current work is for; without an answer an entry goes to the
    | `unassigned` chain, which has its own explicit read. An app without
    | tenants sets `enabled` to false and gets the one tenant named in `single`.
    */
    'tenancy' => [
        'enabled' => true,
        'single' => 'app',
    ],

    /*
    | What happens when an entry cannot be saved. `fail` throws, so the action
    | fails too when it runs in the same transaction or after the call. It
    | cannot undo work that was already committed. `report` lets the action go
    | on and tells Laravel's exception handler, the log channel below and a
    | FancyAuditLog\Laravel\Events\EntryNotSaved event.
    |
    | `events` holds names or patterns with `*`. An exact name wins, then the
    | longest pattern.
    */
    'on_failure' => [
        'default' => 'fail',
        'events' => [
            // 'report.viewed' => 'report',
        ],
    ],

    /*
    | What happens to an entry when the transaction round it rolls back.
    | `with_action` saves it in that transaction: both commit or neither does.
    | `keep` saves it at once on a second connection to the same database, for
    | refused and failed attempts. A kept entry inside an open transaction that
    | says `succeeded` is stored as `attempted`.
    |
    | On SQLite a second connection cannot write while the first one does, so
    | kept entries wait in memory until the transaction ends. A crash in
    | between loses them, and `keep` together with `fail` is refused there.
    */
    'on_rollback' => [
        'default' => 'with_action',
        'events' => [
            // 'permission.*' => 'keep',
        ],
    ],

    /*
    | For a test suite that wraps each test in a transaction: such a test does
    | not see what a second connection wrote. True makes `keep` write on the
    | main connection. Never set it in production: a rollback then takes the
    | entry with it.
    */
    'keep_on_main_connection' => env('FANCY_AUDIT_LOG_KEEP_ON_MAIN', false),

    // A channel from config/logging.php that also hears about entries that were not saved. Null is none.
    'failure_channel' => env('FANCY_AUDIT_LOG_FAILURE_CHANNEL'),

    /*
    | Kept beside the chain, where they can be erased. The address is the one
    | Laravel reports: behind a proxy it is right only when you have set your
    | trusted proxies. An entry says whether a value was switched off or absent.
    */
    'network' => [
        'ip' => true,
        'user_agent' => true,
    ],

    /*
    | Subject types whose id names a person, so it is kept beside the chain and
    | can be erased. The models of your auth providers are always on the list:
    | the default guard's as `user`, any other under its provider's name. Only
    | the exact class counts: a subclass goes by its own class name, because it
    | may have ids of its own. When it shares them, say so here:
    | [App\Models\Staff::class => 'user'].
    */
    'person_types' => ['user'],

    /*
    | The auth provider whose users are called `user`. Null takes the one behind
    | `auth.defaults.guard`, as it is when the app boots. Name it here when your
    | default guard has no provider and you have more than one.
    */
    'user_provider' => null,

    /*
    | Redaction works by key name and by a few known value shapes. It misses a
    | secret written inside ordinary text. `not_secret` lists keys that only
    | look secret, such as `token_count`. `personal_keys` adds payload keys
    | whose values are kept beside the chain; `*email` means "ends with email".
    | For a rule of your own, bind FancyAuditLog\RedactionRule.
    */
    'redaction' => [
        'not_secret' => [],
        'personal_keys' => [],
    ],

    /*
    | After erasure a person's values are gone. `pseudonym` keeps their entries
    | filed under one keyed hash, so the log still shows that the same erased
    | person did several things. That may still count as personal data: ask your
    | counsel, and set it to false to keep nothing.
    */
    'erasure' => [
        'pseudonym' => true,
    ],

    /*
    | With a release of particle-academy/fancy-compliance that has the data-rights
    | API (0.1.2 does not), exports and erasures of a person include this log.
    | Without one this does nothing. `keys` maps each person type here to the name
    | of the key your DataRights key resolver gives it.
    */
    'compliance' => [
        'enabled' => true,
        'keys' => ['user' => 'user'],
    ],

    /*
    | Off until you set a number of days. Schedule `audit-log:prune` to run it.
    | `tenants` overrides the days per tenant id; null there keeps everything.
    | `verify_first` checks the whole chain before cutting it, so that pruning
    | cannot remove the evidence of a problem.
    */
    'prune' => [
        'days' => null,
        'tenants' => [],
        'verify_first' => true,
    ],

    /*
    | Optional listeners. They never stop a sign-in: a failure is reported.
    | `auth` records Laravel's sign-in events, `passkeys` those of
    | particle-academy/fancy-passkeys. A passkey sign-in gives two entries, so
    | count `auth.signed_in`.
    */
    'listeners' => [
        'auth' => false,
        'passkeys' => false,
    ],

    /*
    | Every limit. A zero or a negative number is refused at boot, never read as
    | "no limit". A payload over a limit is replaced by a marker, and the entry
    | is still written.
    */
    'limits' => [
        // The payload after redaction: bytes, levels, members in total, and characters in one string.
        'payload_bytes' => 8192,
        'payload_depth' => 8,
        'payload_keys' => 100,
        'payload_string' => 2048,
        // Characters. The first three can be at most 191, the width of their columns.
        'event' => 96,
        'subject_type' => 191,
        'subject_id' => 191,
        'name' => 191,
        'user_agent' => 512,
        // Entries on a page.
        'page' => 50,
        'page_max' => 200,
        // Entries given a number in one transaction, and the retries when the chain is busy.
        'seal_batch' => 500,
        'seal_retries' => 5,
        'seal_retry_wait_ms' => 20,
        // Entries removed in one transaction, and values named by one erasure entry. An
        // entry's values are cleared together, so one with more of them than this still goes at once.
        'prune_batch' => 10_000,
        'erase_batch' => 500,
        // Entries read at a time by a verification, and how often it may begin again when the chain is pruned under it.
        'verify_page' => 500,
        'verify_restarts' => 3,
        // Days before a verification counts as old.
        'stale_days' => 7,
        // Minutes an entry may wait to join its chain before audit-log:verify fails. Nothing in a healthy app waits this long.
        'waiting_minutes' => 60,
        // Ids of corrections listed with an entry, newest ones kept. The entry says how many there are.
        'corrections' => 20,
    ],
];
