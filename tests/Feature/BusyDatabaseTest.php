<?php

declare(strict_types=1);

/*
 * Two connections at once, as two requests have. SQLite lets only one of them
 * write, so these run on a database server. A wait that should not happen ends
 * after a second there, and is then reported or thrown.
 */

use FancyAuditLog\Actor;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Tests\Support\Acting;
use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;

/** Tenants 42 and 43 with an entry each, and a second connection called `other`. */
function twoRequests(): Acting
{
    $acting = auditApp(['database.connections.other' => TestApp::connection(), 'fancy-audit-log.limits' => ['seal_retries' => 1, 'seal_retry_wait_ms' => 1]]);
    foreach (['main', 'other'] as $name) {
        DB::connection($name)->statement(TestApp::driver() === 'mysql' ? 'set session innodb_lock_wait_timeout = 1' : "set lock_timeout = '1s'");
    }
    foreach (['43', '42'] as $acting->tenant) {
        AuditLog::audit('n.1');
    }

    return $acting;
}

/** Does something as the other request, whose log is on the other connection. */
function meanwhile(Closure $work): mixed
{
    config(['fancy-audit-log.connection' => 'other']);
    try {
        return $work();
    } finally {
        config(['fancy-audit-log.connection' => null]);
    }
}

/** @return list<string> */
function troubles(): array
{
    return array_map(static fn (Throwable $e): string => $e->getMessage(), TestApp::$reported->all);
}

it('seals an entry while another request that audited has not committed', function (): void {
    twoRequests();
    meanwhile(function (): void {
        DB::connection('other')->beginTransaction();
        AuditLog::audit('long.work');
    });
    AuditLog::audit('n.2');
    $now = auditEvents();
    meanwhile(fn () => DB::connection('other')->commit());

    expect(troubles())->toBe([])->and($now)->toBe(['n.1', 'n.2'])
        ->and(auditEvents())->toBe(['n.1', 'n.2', 'long.work'])->and(array_filter(auditProblems()))->toBe([]);
})->skip(TestApp::driver() === 'sqlite', 'One connection writes at a time on SQLite');

it('seals for one tenant while another tenant\'s entry is being sealed', function (): void {
    $acting = twoRequests();
    $written = 0;
    $armed = true;
    DB::listen(function (QueryExecuted $q) use (&$armed, &$written, $acting): void {
        if ($armed && $q->connectionName === 'main' && str_starts_with($q->sql, 'insert') && str_contains($q->sql, 'audit_log_entries')) {
            $armed = false;
            $acting->tenant = '43';
            // Ids are random, so one entry might slip past a lock on the ids round it. Twenty do not.
            meanwhile(function () use (&$written): void {
                for ($n = 0; $n < 20 && TestApp::$reported->all === []; $n++, $written++) {
                    AuditLog::audit('n.2');
                }
            });
        }
    });
    AuditLog::audit('n.2');

    expect(troubles())->toBe([])->and($written)->toBe(20)->and(auditEvents('t:43'))->toHaveCount(21)
        ->and(auditEvents())->toBe(['n.1', 'n.2'])->and(array_filter(auditProblems()))->toBe([]);
})->skip(TestApp::driver() === 'sqlite', 'One connection writes at a time on SQLite');

it('erases inside a transaction without waiting for other requests, or holding them up', function (): void {
    $acting = twoRequests();
    $acting->actor = Actor::person('user', 'person-7001', 'Ada');
    foreach (['42', '43'] as $acting->tenant) {
        AuditLog::audit('by.ada');
    }
    $acting->actor = null;
    meanwhile(function (): void {
        DB::connection('other')->beginTransaction();
        AuditLog::audit('long.work');
    });
    DB::beginTransaction();
    $done = AuditLog::erasePerson('user', 'person-7001');
    // The other request can finish, and a third tenant can begin, before the erasure commits.
    $acting->tenant = '44';
    meanwhile(function (): void {
        AuditLog::audit('n.2');
        DB::connection('other')->rollBack();
        AuditLog::audit('n.3');
    });
    $trouble = troubles();
    DB::commit();

    expect($done->complete())->toBeTrue()->and($trouble)->toBe([])->and(auditEvents('t:44'))->toBe(['n.3'])
        ->and(auditEverything())->not->toContain('person-7001')->and(array_filter(auditProblems()))->toBe([]);
})->skip(TestApp::driver() === 'sqlite', 'One connection writes at a time on SQLite');
