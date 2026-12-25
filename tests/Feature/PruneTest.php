<?php

declare(strict_types=1);

use FancyAuditLog\AuditRefused;
use FancyAuditLog\InvalidAuditConfiguration;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Console\PruneCommand;
use FancyAuditLog\Pruner;
use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Support\Facades\DB;

/** `$old` entries, then 40 days, then `$new` more. */
function agedEntries(int $old, int $new, array $config = []): void
{
    auditApp($config);
    auditRequest();
    foreach (range(1, $old) as $n) {
        AuditLog::audit("old.{$n}");
    }
    TestApp::$clock->move('+40 days');
    for ($n = 1; $n <= $new; $n++) {
        AuditLog::audit("new.{$n}");
    }
}

it('removes the oldest entries with their values and says so first', function (): void {
    agedEntries(3, 2);
    $last = DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', 3)->value('hash');
    $result = app(Pruner::class)->prune('t:42', 30);
    $entry = json_decode(DB::table('audit_log_entries')->where('event', 'audit_log.pruned')->value('body'));

    expect($result->count)->toBe(3)->and(auditEvents())->toBe(['new.1', 'new.2', 'audit_log.pruned'])
        ->and(DB::table('audit_log_personal')->min('seq'))->toEqual(4)
        ->and($entry)->act->toBe('maintenance')->seq->toBe(6)
        ->and($entry->actor)->kind->toBe('system')->id->toBe('fancy-audit-log')
        ->and($entry->payload)->count->toBe(3)->upTo->toBe(3)->lastHash->toBe($last)
        ->and($entry->payload->policy)->days->toBe(30)->before->toBe('2027-01-03T12:00:00.000000Z')
        ->and(array_filter(auditProblems()))->toBe([])
        ->and(app(Pruner::class)->prune('t:42', 30)->count)->toBe(0);
});

it('can remove every entry but the one that says so, again and again', function (): void {
    agedEntries(3, 0);
    app(Pruner::class)->prune('t:42', 30);
    expect(auditEvents())->toBe(['audit_log.pruned'])->and(array_filter(auditProblems()))->toBe([]);
    TestApp::$clock->move('+40 days');
    app(Pruner::class)->prune('t:42', 30);
    expect(DB::table('audit_log_entries')->where('chain', 't:42')->pluck('seq')->all())->toEqual([5])->and(array_filter(auditProblems()))->toBe([]);
    AuditLog::audit('new.1');
    expect(auditEvents())->toBe(['audit_log.pruned', 'new.1'])->and(array_filter(auditProblems()))->toBe([]);
});

it('never prunes from the middle, whatever the clock did', function (): void {
    auditApp();
    AuditLog::audit('old.1');
    TestApp::$clock->move('+40 days');
    AuditLog::audit('new.1');
    TestApp::$clock->move('-40 days');
    AuditLog::audit('old.2');
    TestApp::$clock->move('+40 days');
    $result = app(Pruner::class)->prune('t:42', 30);

    // old.2 is old enough, but it comes after an entry that is not.
    expect($result->count)->toBe(1)->and(auditEvents())->toBe(['new.1', 'old.2', 'audit_log.pruned'])
        ->and(array_filter(auditProblems()))->toBe([]);
});

it('works in batches, each with an entry of its own', function (): void {
    agedEntries(5, 1, ['fancy-audit-log.limits' => ['prune_batch' => 2]]);

    expect(app(Pruner::class)->prune('t:42', 30)->count)->toBe(5)
        ->and(auditEvents())->toBe(['new.1', 'audit_log.pruned', 'audit_log.pruned', 'audit_log.pruned'])
        ->and(array_filter(auditProblems()))->toBe([]);
});

it('leaves a chain that verifies wherever it is stopped', function (): void {
    for ($stop = 1; ; $stop++) {
        agedEntries(3, 1);
        $before = auditEvents();
        $seen = 0;
        $armed = true;
        DB::listen(function () use (&$seen, &$armed, $stop): void {
            if ($armed && ++$seen === $stop) {
                throw new RuntimeException('stopped');
            }
        });
        try {
            app(Pruner::class)->prune('t:42', 30);
            $stopped = false;
        } catch (Throwable $e) {
            $stopped = true;
        }
        $armed = false;
        if (! $stopped) {
            break;
        }
        // All of it or none of it.
        expect(auditEvents())->toBeIn([$before, ['new.1', 'audit_log.pruned']], "stopped at statement {$stop}")
            ->and(array_filter(auditProblems()))->toBe([], "stopped at statement {$stop}");
    }
    expect($stop)->toBeGreaterThan(10);
});

it('does not cut a chain that fails verification', function (): void {
    agedEntries(3, 1);
    DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', 2)->update(['body' => '{}']);
    $result = app(Pruner::class)->prune('t:42', 30);

    expect($result)->count->toBe(0)->problem->toBe('hash_mismatch')->and(auditEvents())->toHaveCount(4);
});

it('never prunes the platform chain', function (): void {
    agedEntries(1, 0);

    expect(fn () => app(Pruner::class)->prune('platform', 30))->toThrow(AuditRefused::class)
        ->and(fn () => app(Pruner::class)->prune('t:42', 0))->toThrow(InvalidAuditConfiguration::class);
});

it('is off until a number of days is set, and follows each tenant', function (): void {
    agedEntries(2, 1);
    [$code, $text] = auditCommand(PruneCommand::class);
    expect($code)->toBe(0)->and($text)->toContain('Nothing to do')->and(auditEvents())->toHaveCount(3);

    $acting = app(FancyAuditLog\ActorResolver::class);
    foreach (['7', 'a.b'] as $acting->tenant) {
        TestApp::$clock->move('-40 days');
        AuditLog::audit('old.1');
        TestApp::$clock->move('+40 days');
    }
    config(['fancy-audit-log.prune' => ['days' => 30, 'tenants' => ['7' => null, 'a.b' => 90]]]);
    [$code, $text] = auditCommand(PruneCommand::class, ['--dry-run' => true]);
    expect($code)->toBe(0)->and($text)->toContain('Would remove 2 entries from 2 chains.')->and(auditEvents())->toHaveCount(3);
    [$code, $text] = auditCommand(PruneCommand::class);
    expect($code)->toBe(0)->and($text)->toContain('Removed 2 entries from 2 chains.')
        ->and(auditEvents('t:7'))->toBe(['old.1'])->and(auditEvents('t:a.b'))->toBe(['old.1'])->and(auditEvents())->toBe(['new.1', 'audit_log.pruned']);
});
