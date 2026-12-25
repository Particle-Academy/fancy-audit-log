<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Console\ResolveCommand;
use FancyAuditLog\Laravel\Console\VerifyCommand;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;

/** Several things wrong with one chain at once: the worst is the verdict, and the others are still named. */

function wreck(string $what): void
{
    $entries = DB::table('audit_log_entries')->where('chain', 't:42');
    match ($what) {
        'not_verifiable' => (clone $entries)->where('seq', 1)->update(['mac' => str_repeat('0', 64)]),
        'column_mismatch' => (clone $entries)->where('seq', 2)->update(['event' => 'something.else']),
        'waiting_refused' => DB::table('audit_log_inbox')->insert(['id' => str_repeat('a', 32), 'chain' => 't:42', 'saved_at' => 'x', 'fields' => '{', 'personal' => '[]', 'mac' => 'x', 'refused' => 'not_ours']),
        'waiting_too_long' => (function (): void {
            leaveWaiting(fn () => AuditLog::audit('late.entry'));
            TestApp::$clock->move('+61 minutes');
        })(),
        'erasure_undone' => (function (): void {
            $before = DB::table('audit_log_personal')->get()->map(fn (object $row): array => (array) $row)->all();
            AuditLog::erasePerson('user', '7');
            DB::table('audit_log_personal')->delete();
            DB::table('audit_log_personal')->insert($before);
        })(),
        // The chain is deleted and begins again.
        'chain_missing' => (function (): void {
            foreach (['chains', 'entries', 'personal'] as $table) {
                DB::table("audit_log_{$table}")->where('chain', 't:42')->delete();
            }
            AuditLog::audit('n.1');
            AuditLog::audit('n.2');
        })(),
        // The platform chain is deleted, and begins again with another tenant.
        'opening_missing' => (function (): void {
            foreach (['chains', 'entries'] as $table) {
                DB::table("audit_log_{$table}")->where('chain', 'platform')->delete();
            }
            AuditLog::audit('n.3');
        })(),
    };
}

/** Two entries of person 7, then what is wrong with them, in the order in which it happens. */
function wrecked(string ...$wrongs): void
{
    $acting = auditApp();
    $acting->actor = Actor::person('user', '7');
    AuditLog::audit('n.1');
    AuditLog::audit('n.2');
    foreach ($wrongs as $what) {
        $acting->tenant = $what === 'opening_missing' ? 'other' : '42';
        wreck($what);
    }
}

it('gives the worst problem as the verdict and names the others', function (string $worst, string $other, bool $otherFirst = false): void {
    wrecked(...($otherFirst ? [$other, $worst] : [$worst, $other]));
    $problem = auditProblems()['t:42'];
    // Looked at by reading only: the command seals what waits before it verifies.
    expect($problem)->toBe($worst);
    if ($worst === 'waiting_too_long') {
        return;
    }
    [$code, $text] = auditCommand(VerifyCommand::class);

    expect($code)->toBe(1)->and($text)->toMatch("/\[t:42\] FAILED[^\n]*{$worst}/")
        ->toContain($other)->not->toContain('chain itself is good');
})->with([
    'restarted, and a spoiled check' => ['chain_missing', 'not_verifiable'],
    'platform deleted, and a spoiled check' => ['opening_missing', 'not_verifiable'],
    'changed entry, and a spoiled check' => ['column_mismatch', 'not_verifiable'],
    'erased values back, and a spoiled check' => ['erasure_undone', 'not_verifiable'],
    'refused row, and a spoiled check' => ['waiting_refused', 'not_verifiable'],
    'waits too long, and a spoiled check' => ['waiting_too_long', 'not_verifiable'],
    'restarted, and a changed entry' => ['chain_missing', 'column_mismatch'],
    'platform deleted, and a changed entry' => ['opening_missing', 'column_mismatch'],
    'changed entry, after erased values that are back' => ['column_mismatch', 'erasure_undone', true],
    'restarted, and erased values back' => ['chain_missing', 'erasure_undone'],
    'changed entry, and a refused row' => ['column_mismatch', 'waiting_refused'],
    'erased values back, and a refused row' => ['erasure_undone', 'waiting_refused'],
]);

it('calls the chain good only when nothing else is wrong with it', function (): void {
    wrecked('not_verifiable');
    expect(auditCommand(VerifyCommand::class)[1])->toContain('The chain itself is good.')
        // After a problem the short run is a full one.
        ->and(auditCommand(VerifyCommand::class, ['--since-last' => true])[1])->toContain('The chain itself is good.');

    // This one did not look at everything, so it does not say that.
    wrecked();
    auditCommand(VerifyCommand::class);
    $id = AuditLog::audit('n.3');
    DB::table('audit_log_entries')->where('id', $id)->update(['mac' => 'x']);
    expect(auditCommand(VerifyCommand::class, ['--since-last' => true])[1])->toContain('at entry 3: not_verifiable')->not->toContain('chain itself is good');
});

it('does not start a short run after a problem that another one stood before', function (string $behind): void {
    wrecked($behind, 'waiting_refused');
    auditCommand(VerifyCommand::class);
    $row = (string) DB::table('audit_log_inbox')->value('position');
    auditCommand(ResolveCommand::class, ['row' => $row, '--delete' => true]);

    expect(auditProblems(sinceLast: true)['t:42'])->toBe($behind)
        ->and(DB::table('audit_log_chains')->where('chain', 't:42')->value('verified_full_at'))->toBeNull();
})->with(['not_verifiable', 'erasure_undone']);

it('still names a restarted chain and a refused row when the chain keeps moving', function (string $wrong): void {
    wrecked($wrong);
    // Pruned again and again while it is read: there is no verdict about its entries.
    DB::table('audit_log_chains')->where('chain', 't:42')->increment('pruned_seq');
    $busy = false;
    DB::listen(function (QueryExecuted $q) use (&$busy): void {
        if (! $busy && str_starts_with($q->sql, 'select') && str_contains($q->sql, 'audit_log_entries') && str_contains($q->sql, 'limit') && in_array('t:42', $q->bindings, true)) {
            $busy = true;
            DB::table('audit_log_chains')->where('chain', 't:42')->increment('pruned_seq');
            $busy = false;
        }
    });
    $text = auditCommand(VerifyCommand::class)[1];

    expect($text)->toContain('moved_during_run')->toContain($wrong);
})->with(['chain_missing', 'waiting_refused']);
