<?php

declare(strict_types=1);

use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Console\VerifyCommand;
use FancyAuditLog\Tests\Support\TestApp;
use FancyAuditLog\Verifier;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

const RESOLVE = 'FancyAuditLog\Laravel\Console\ResolveCommand';

/** An inbox row nobody can read. */
function unreadable(array $over = []): int
{
    return (int) DB::table('audit_log_inbox')->insertGetId([...['id' => str_repeat('a', 32), 'chain' => 't:42', 'saved_at' => 'x', 'fields' => '{', 'personal' => '[]'], ...$over]
        + (Schema::hasColumn('audit_log_inbox', 'mac') ? ['mac' => 'x'] : []), 'position');
}

it('goes on past a waiting row it cannot read, and verify names it', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    $row = unreadable();
    AuditLog::audit('n.2');
    AuditLog::audit('n.3');
    [$code, $text] = auditCommand(VerifyCommand::class);

    expect(auditEvents())->toBe(['n.1', 'n.2', 'n.3'])->and($code)->toBe(1)
        ->and($text)->toContain("inbox row {$row}")->toContain('waiting_refused')
        // Told to the app at the time, once.
        ->and(TestApp::$reported->all)->toHaveCount(1)->and(TestApp::$reported->all[0]->getMessage())->toContain("inbox row {$row}");
});

it('gives an operator a way out that keeps the evidence', function (bool $delete): void {
    auditApp();
    AuditLog::audit('n.1');
    $row = unreadable(['fields' => '{"planted":1']);
    AuditLog::audit('n.2');
    $before = (array) DB::table('audit_log_inbox')->first();
    [$code, $text] = auditCommand(RESOLVE, ['row' => (string) $row] + ($delete ? ['--delete' => true] : []));
    $entry = json_decode(DB::table('audit_log_entries')->where('event', 'audit_log.waiting_refused')->value('body'));

    expect($code)->toBe(0)->and($entry)->act->toBe('maintenance')->chain->toBe('platform')
        ->and($entry->payload)->chain->toBe('t:42')->deleted->toBe($delete)->row->toBe($row)->problem->toBe('not_ours')->sha256->toMatch('/^[0-9a-f]{64}$/')
        ->and($text)->toContain($entry->payload->sha256)->not->toContain('planted')
        ->and(auditCommand(VerifyCommand::class)[0])->toBe(0)
        ->and(DB::table('audit_log_inbox')->count())->toBe($delete ? 0 : 1);
    if (! $delete) {
        expect((array) DB::table('audit_log_inbox')->first(['id', 'chain', 'saved_at', 'fields', 'personal', 'mac']))->toBe(array_intersect_key($before, array_flip(['id', 'chain', 'saved_at', 'fields', 'personal', 'mac'])));
        // The record is about these exact bytes.
        DB::table('audit_log_inbox')->update(['fields' => '{"planted":2']);
        expect(auditCommand(VerifyCommand::class)[0])->toBe(1);
    }
})->with(['kept' => [false], 'deleted' => [true]]);

it('records a refused row of no chain on the platform chain', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    $row = unreadable(['chain' => "t:<error>\u{202E}"]);
    [$code, $text] = auditCommand(VerifyCommand::class);
    expect($code)->toBe(1)->and($text)->toContain('t:<error>[U+202E]')
        ->and(auditCommand(RESOLVE, ['row' => (string) $row])[0])->toBe(0)
        ->and(auditEvents('platform'))->toBe(['audit_log.chain_opened', 'audit_log.waiting_refused'])
        ->and(auditCommand(VerifyCommand::class)[0])->toBe(0);
});

it('resolves only a row that was refused', function (): void {
    auditApp();
    expect(auditCommand(RESOLVE, ['row' => '1'])[0])->toBe(1)->and(auditCommand(RESOLVE, ['row' => 'x'])[0])->toBe(1);
    DB::beginTransaction();
    AuditLog::audit('n.1');
    $position = DB::table('audit_log_inbox')->value('position');
    expect(auditCommand(RESOLVE, ['row' => (string) $position])[0])->toBe(1)->and(DB::table('audit_log_inbox')->count())->toBe(1);
    DB::rollBack();
});

it('does not believe a mark that hides a good entry', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    leaveWaiting(fn () => AuditLog::audit('n.2'));
    DB::table('audit_log_inbox')->update(['refused' => 'not_ours', 'resolved_by' => DB::table('audit_log_entries')->where('chain', 't:42')->value('id')]);

    expect(auditCommand(VerifyCommand::class)[0])->toBe(1);
});

it('fails when sealing failed, and when an entry has waited too long', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    Schema::rename('audit_log_personal', 'hidden');
    auditRequest();
    AuditLog::audit('n.2');
    Schema::rename('hidden', 'audit_log_personal');
    // Every try to seal it fails, while everything else can be read.
    DB::listen(function (QueryExecuted $q): void {
        if (str_starts_with($q->sql, 'insert') && str_contains($q->sql, 'audit_log_personal')) {
            throw new RuntimeException('disk full');
        }
    });
    expect(auditProblems()['t:42'])->toBeNull();
    [$code, $text] = auditCommand(VerifyCommand::class);
    expect($code)->toBe(1)->and($text)->toContain('could not be sealed');

    TestApp::$clock->move('+61 minutes');
    expect(auditProblems()['t:42'])->toBe('waiting_too_long');
});

it('skips a waiting row that somebody else took', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    leaveWaiting(fn () => AuditLog::audit('n.2'));
    $armed = true;
    DB::listen(function (QueryExecuted $q) use (&$armed): void {
        if ($armed && str_starts_with($q->sql, 'select') && str_contains($q->sql, 'audit_log_inbox') && str_contains($q->sql, 'order by')) {
            $armed = false;
            DB::table('audit_log_inbox')->delete();
        }
    });
    app(FancyAuditLog\Sealer::class)->seal('t:42');

    expect($armed)->toBeFalse()->and(auditEvents())->toBe(['n.1'])->and(array_filter(auditProblems()))->toBe([]);
});

it('tries again when the chain was busy, and gives up after the set number', function (int $busy, bool $sealed): void {
    auditApp(['fancy-audit-log.limits' => ['seal_retries' => 2, 'seal_retry_wait_ms' => 1]]);
    AuditLog::audit('n.1');
    DB::listen(function (QueryExecuted $q) use (&$busy): void {
        if (str_starts_with($q->sql, 'insert') && str_contains($q->sql, 'audit_log_entries') && $busy-- > 0) {
            throw new PDOException('SQLSTATE[HY000]: General error: 5 database is locked');
        }
    });
    AuditLog::audit('n.2');

    expect(auditEvents())->toBe($sealed ? ['n.1', 'n.2'] : ['n.1'])->and(TestApp::$reported->all)->toHaveCount($sealed ? 0 : 1);
})->with([[2, true], [3, false]]);

it('never reads from a replica', function (): void {
    $acting = auditApp();
    $acting->readable = ['42'];
    $acting->actor = FancyAuditLog\Actor::person('user', 7);
    // A replica that has nothing yet.
    DB::connection()->setReadPdo(new PDO('sqlite::memory:'));
    $id = AuditLog::audit('n.1');
    AuditLog::correct($id, ['n' => 2]);
    expect(array_column(AuditLog::forTenant('42')->page()->entries, 'event'))->toBe(['n.1', 'n.1'])
        ->and(app(Verifier::class)->all())->toHaveCount(2)->each(fn ($r) => $r->ok->toBeTrue())
        ->and(AuditLog::erasePerson('user', 7)->values)->toBe(2)
        ->and(app(FancyAuditLog\Pruner::class)->prune('t:42', 1)->problem)->toBeNull();
});

it('refuses nothing when somebody else sealed the first entry a moment ago', function (): void {
    auditApp();
    leaveWaiting(fn () => AuditLog::audit('n.1'));
    $armed = true;
    DB::listen(function (QueryExecuted $q) use (&$armed): void {
        if ($armed && str_starts_with($q->sql, 'select') && str_contains($q->sql, 'audit_log_inbox') && str_contains($q->sql, 'order by')) {
            $armed = false;
            $mine = app(FancyAuditLog\Sealer::class);
            app()->forgetInstance(FancyAuditLog\Sealer::class);
            app(FancyAuditLog\Sealer::class)->seal('t:42');
            app()->instance(FancyAuditLog\Sealer::class, $mine);
        }
    });
    app(FancyAuditLog\Sealer::class)->seal('t:42');

    expect($armed)->toBeFalse()->and(auditEvents())->toBe(['n.1'])->and(TestApp::$reported->all)->toBe([])
        ->and(array_filter(auditProblems()))->toBe([]);
});

it('records nothing about a row that somebody else dealt with a moment ago', function (bool $good, bool $delete): void {
    auditApp();
    AuditLog::audit('n.1');
    if ($good) {
        leaveWaiting(fn () => AuditLog::audit('n.2'));
        DB::table('audit_log_inbox')->update(['refused' => 'not_ours']);
    } else {
        unreadable(['refused' => 'not_ours']);
    }
    $row = (string) DB::table('audit_log_inbox')->value('position');
    $armed = true;
    // The other run comes right after this one read the row.
    DB::listen(function (QueryExecuted $q) use (&$armed, $row): void {
        if ($armed && str_starts_with($q->sql, 'select') && str_contains($q->sql, 'audit_log_inbox') && ! str_contains($q->sql, 'order by')) {
            $armed = false;
            auditCommand(RESOLVE, ['row' => $row, '--delete' => true]);
        }
    });
    [$code, $text] = auditCommand(RESOLVE, ['row' => $row] + ($delete ? ['--delete' => true] : []));

    expect($armed)->toBeFalse()->and($code)->toBe(1)->and($text)->toContain('somebody else')
        ->and(auditEvents())->toBe($good ? ['n.1', 'n.2'] : ['n.1'])
        ->and(DB::table('audit_log_entries')->where('event', 'audit_log.waiting_refused')->count())->toBe($good ? 0 : 1)
        ->and(auditCommand(VerifyCommand::class)[0])->toBe(0);
})->with(['good row' => [true], 'bad row' => [false]])->with(['deleting' => [true], 'keeping' => [false]]);

it('records a decision about a row once', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    $row = (string) unreadable(['refused' => 'not_ours']);
    expect(auditCommand(RESOLVE, ['row' => $row])[0])->toBe(0)->and(auditCommand(RESOLVE, ['row' => $row])[0])->toBe(0)
        ->and(DB::table('audit_log_entries')->where('event', 'audit_log.waiting_refused')->count())->toBe(1);
    auditCommand(RESOLVE, ['row' => $row, '--delete' => true]);
    expect(DB::table('audit_log_entries')->where('event', 'audit_log.waiting_refused')->count())->toBe(2)
        ->and(DB::table('audit_log_inbox')->count())->toBe(0);
});
