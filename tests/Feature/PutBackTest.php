<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Console\VerifyCommand;
use FancyAuditLog\Sealer;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\TestApp;
use FancyAuditLog\Verifier;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;

/** Things put into the database behind the log's back: old rows, impossible numbers, spoiled checks. */

/** @return list<array<string, mixed>> */
function personalRows(): array
{
    return DB::table('audit_log_personal')->get()->map(fn (object $row): array => (array) $row)->all();
}

function restorePersonal(array $rows): void
{
    DB::table('audit_log_personal')->delete();
    DB::table('audit_log_personal')->insert($rows);
}

/** Runs it, and says whether it had to be stopped because it would never end. The log keeps the text of a cause to itself, so that cannot tell. */
function endless(Closure $work): bool
{
    [$queries, $stopped, $on] = [0, false, true];
    DB::listen(function () use (&$queries, &$stopped, &$on): void {
        if ($on && ++$queries > 1000) {
            $stopped = true;
            throw new RuntimeException('this never ends');
        }
    });
    try {
        $work();
    } catch (FancyAuditLog\AuditException) {
        // Stopping with an exception of its own is an answer too.
    } finally {
        $on = false;
    }

    return $stopped;
}

it('sees erased values that were put back, and erasing again repairs it', function (): void {
    $acting = auditApp();
    $acting->actor = Actor::person('user', '7', 'Ada Example');
    AuditLog::audit('n.1', Subject::of('user', '8'));
    AuditLog::audit('n.2');
    $backup = personalRows();
    AuditLog::erasePerson('user', '7');
    AuditLog::audit('n.3');
    expect(array_filter(auditProblems()))->toBe([]);
    $good = (array) DB::table('audit_log_chains')->where('chain', 't:42')->first();

    // The table comes back from a backup made before the erasure; what was written since is kept.
    $since = array_filter(personalRows(), fn (array $row): bool => $row['seq'] > 2);
    restorePersonal([...$backup, ...$since]);
    // A run over the new entries alone does not read those again. The documentation says so.
    expect(auditProblems(sinceLast: true)['t:42'])->toBeNull();
    [$code, $text] = auditCommand(VerifyCommand::class);
    expect($code)->toBe(1)->and($text)->toContain('erasure_undone')->and($text)->not->toContain('Ada')
        // After a failure the short run is a full one.
        ->and(auditProblems(sinceLast: true)['t:42'])->toBe('erasure_undone');
    // Unless somebody puts the old result back. It is one that was really given, so only a full run counts then.
    DB::table('audit_log_chains')->where('chain', 't:42')->update(array_filter($good, fn (string $c): bool => str_starts_with($c, 'verified_'), ARRAY_FILTER_USE_KEY));
    expect(auditProblems(sinceLast: true)['t:42'])->toBeNull()->and(auditProblems()['t:42'])->toBe('erasure_undone');

    AuditLog::erasePerson('user', '7');
    expect(array_filter(auditProblems()))->toBe([]);
});

it('finds a refused inbox row whatever its number', function (int $position): void {
    $acting = auditApp();
    $acting->actor = Actor::person('user', '7');
    AuditLog::audit('n.1');
    leaveWaiting(fn () => AuditLog::audit('n.2'));
    DB::table('audit_log_inbox')->update(['position' => $position, 'refused' => 'not_ours', 'mac' => 'x']);
    [$code, $text] = auditCommand(VerifyCommand::class);

    expect($code)->toBe(1)->and($text)->toContain("inbox row {$position}")
        ->and(fn () => AuditLog::erasePerson('user', '7'))->toThrow(FancyAuditLog\ErasureIncomplete::class, "Inbox row {$position}");

    // The command it prints works as printed.
    preg_match('/audit-log:(resolve .*'.$position.')/', $text, $found);
    $command = app(FancyAuditLog\Laravel\Console\ResolveCommand::class);
    $command->setLaravel(app());
    $line = new Symfony\Component\Console\Input\StringInput(substr($found[1], strlen('resolve ')));
    expect($command->run($line, new Symfony\Component\Console\Output\NullOutput()))->toBe(0)
        ->and(auditCommand(VerifyCommand::class)[0])->toBe(0);
    // Kept, it may still name somebody.
    expect(fn () => AuditLog::erasePerson('user', '7'))->toThrow(FancyAuditLog\ErasureIncomplete::class, '--delete');
    auditCommand(FancyAuditLog\Laravel\Console\ResolveCommand::class, ['row' => (string) $position, '--delete' => true]);
    expect(AuditLog::erasePerson('user', '7')->complete())->toBeTrue()
        ->and(auditCommand(VerifyCommand::class)[0])->toBe(0);
})->with([0, -5]);

it('seals a waiting row whatever its number', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    foreach ([0, -5] as $position) {
        $row = leaveWaiting(fn () => AuditLog::audit("n.{$position}"));
        DB::table('audit_log_inbox')->where('position', $row['position'])->update(['position' => $position]);
    }
    app(Sealer::class)->sealAll('t:42');

    expect(auditEvents())->toBe(['n.1', 'n.-5', 'n.0'])->and(array_filter(auditProblems()))->toBe([]);
});

it('checks the keyed check of every entry', function (string $chain): void {
    auditApp();
    AuditLog::audit('n.1');
    AuditLog::audit('n.2');
    DB::table('audit_log_entries')->where('chain', $chain)->where('seq', 1)->update(['mac' => str_repeat('0', 64)]);
    [$code, $text] = auditCommand(VerifyCommand::class);

    expect($code)->toBe(1)->and(auditProblems()[$chain])->toBe('not_verifiable')->and($text)->toContain('not_verifiable')->toContain('previous_keys');
})->with(['t:42', 'platform']);

it('accepts entries sealed under a previous key, and says when that key is gone', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    [$old, $new] = [TestApp::KEY, str_repeat('n', 32)];
    auditKeys($new, [$old]);
    AuditLog::audit('n.2');
    expect(array_filter(auditProblems()))->toBe([]);

    auditKeys($new, []);
    $report = app(Verifier::class)->chain('t:42');
    // Not called changed: the chain itself is good.
    expect($report->problem)->toBe('not_verifiable')->and($report->problemSeq)->toBe(1)->and($report->problems)->toHaveCount(1);
});

it('ends when a number in the database is not one', function (string $table, string $chain): void {
    // Full pages, so that every loop asks for the next one.
    $acting = auditApp(['fancy-audit-log.limits' => ['verify_page' => 2, 'erase_batch' => 2, 'page' => 1, 'page_max' => 1]]);
    $acting->actor = Actor::person('user', '7');
    foreach (['a', 'b', 'c', '42', '42', '42', '42'] as $tenant) {
        $acting->tenant = $tenant;
        AuditLog::audit('n.1');
    }
    DB::table($table)->where('chain', $chain)->where('seq', 4)->update(['seq' => 'zz']);
    $writer = new FancyCompliance\DataRights\ExportWriter();
    $keys = FancyCompliance\DataRights\SubjectKeys::of(['user' => '7']);

    expect(endless(fn () => auditProblems()))->toBeFalse()
        ->and(endless(fn () => new FancyAuditLog\Laravel\Compliance\AuditLogRegistrant()->export($keys, $writer)))->toBeFalse()
        ->and(endless(fn () => AuditLog::erasePerson('user', '7')))->toBeFalse()
        ->and(auditCommand(VerifyCommand::class)[0])->toBe(1);
})->with([
    'platform entry' => ['audit_log_entries', 'platform'],
    'tenant entry' => ['audit_log_entries', 't:42'],
    'personal value' => ['audit_log_personal', 't:42'],
])->skip(fn (): bool => TestApp::driver() !== 'sqlite', 'only SQLite stores text in a number column');

it('sees an entry before the first', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    $row = (array) DB::table('audit_log_entries')->where('chain', 't:42')->first();
    DB::table('audit_log_entries')->insert([...$row, 'seq' => 0, 'id' => str_repeat('f', 32)]);

    expect(auditProblems()['t:42'])->toBe('sequence_gap');
});

it('says nothing false about a tenant whose first entry was sealed during the run', function (): void {
    $acting = auditApp();
    AuditLog::audit('n.1');
    $acting->tenant = 'new';
    leaveWaiting(fn () => AuditLog::audit('n.2'));
    $armed = true;
    DB::listen(function (QueryExecuted $q) use (&$armed): void {
        // The walk of the platform chain begins after the openings were read.
        if ($armed && str_contains($q->sql, 'max(') && ($q->bindings[0] ?? '') === 'platform') {
            $armed = false;
            app(Sealer::class)->seal('t:new');
        }
    });

    expect(auditProblems()['t:new'])->toBeNull()->and($armed)->toBeFalse()->and(auditEvents('t:new'))->toBe(['n.2']);
});
