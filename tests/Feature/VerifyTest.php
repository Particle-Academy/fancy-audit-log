<?php

declare(strict_types=1);

use FancyAuditLog\AuditException;
use FancyAuditLog\HeadKeys;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Console\VerifyCommand;
use FancyAuditLog\Pruner;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\TestApp;
use FancyAuditLog\Verifier;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;

/** Five entries, the third about a person. */
function fiveEntries(array $config = []): void
{
    $acting = auditApp($config);
    $acting->readable = ['42'];
    auditRequest();
    foreach (range(1, 5) as $n) {
        AuditLog::audit("n.{$n}", $n === 3 ? Subject::of('user', 9) : null);
        TestApp::$clock->move('+1 minute');
    }
}

function entry(int $seq): Illuminate\Database\Query\Builder
{
    return DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', $seq);
}

function personalOf(int $seq, string $slot): Illuminate\Database\Query\Builder
{
    return DB::table('audit_log_personal')->where('chain', 't:42')->where('seq', $seq)->where('slot', $slot);
}

/** What `forTenant('42')` says about its chain. */
function statusOf42(): FancyAuditLog\VerificationStatus
{
    return AuditLog::forTenant('42')->verification();
}

it('finds each kind of change in the database', function (Closure $tamper, string $problem, ?int $seq): void {
    fiveEntries();
    expect(auditProblems()['t:42'])->toBeNull();
    $tamper();
    $report = app(Verifier::class)->chain('t:42');

    expect($report->ok)->toBeFalse()->and($report->problem)->toBe($problem)->and($report->problemSeq)->toBe($seq);
})->with([
    'a changed body' => [fn () => entry(2)->update(['body' => str_replace('n.2', 'n.9', entry(2)->value('body'))]), 'hash_mismatch', 2],
    'a deleted entry' => [fn () => entry(2)->delete(), 'sequence_gap', 3],
    'entries cut from the end' => [fn () => DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', '>', 3)->delete(), 'head_mismatch', 5],
    'entries cut from the end, and the chain row moved back' => [function (): void {
        DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', '>', 3)->delete();
        DB::table('audit_log_chains')->where('chain', 't:42')->update(['last_seq' => 3, 'last_hash' => entry(3)->value('hash')]);
    }, 'head_mismatch', 3],
    'the whole end recomputed' => [function (): void {
        $body = str_replace('n.5', 'n.9', entry(5)->value('body'));
        $hash = FancyAuditLog\Entry::hash(entry(4)->value('hash'), $body);
        entry(5)->update(['body' => $body, 'hash' => $hash, 'event' => 'n.9']);
        DB::table('audit_log_chains')->where('chain', 't:42')->update(['last_hash' => $hash]);
    }, 'head_mismatch', 5],
    'a search column' => [fn () => entry(4)->update(['event' => 'x.y']), 'column_mismatch', 4],
    'a missing address' => [fn () => personalOf(1, 'ip')->delete(), 'personal_missing', 1],
    'an address cleared by hand' => [fn () => personalOf(1, 'ip')->update(['value' => null, 'salt' => null, 'person_type' => 'erased', 'person_id' => null]), 'personal_missing', 1],
    'an address cleared in the name of another entry' => [fn () => personalOf(1, 'ip')->update(['value' => null, 'salt' => null, 'erased_by' => entry(2)->value('id')]), 'personal_missing', 1],
    'a changed address' => [fn () => personalOf(1, 'ip')->update(['value' => '"203.0.113.8"']), 'personal_mismatch', 1],
    'a value filed under somebody else' => [fn () => personalOf(3, 'subject')->update(['person_id' => '10']), 'personal_mismatch', 3],
    'an unasked-for extra value' => [fn () => DB::table('audit_log_personal')->insert(['chain' => 't:42', 'seq' => 1, 'entry_id' => entry(1)->value('id'), 'slot' => 'actor', 'value' => '{}', 'salt' => 'x']), 'personal_mismatch', 1],
    'the oldest entries deleted' => [fn () => DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', '<', 3)->delete(), 'sequence_gap', 3],
    'the whole chain deleted' => [function (): void {
        foreach (['entries', 'chains', 'personal'] as $table) {
            DB::table("audit_log_{$table}")->where('chain', 't:42')->delete();
        }
    }, 'chain_missing', null],
]);

it('notices a chain that was deleted and started again', function (): void {
    fiveEntries();
    foreach (['entries', 'chains', 'personal'] as $table) {
        DB::table("audit_log_{$table}")->where('chain', 't:42')->delete();
    }
    AuditLog::audit('n.1');

    expect(auditProblems())->toBe(['platform' => null, 't:42' => 'chain_missing']);
});

it('lets the database refuse a second entry with the same number', function (): void {
    fiveEntries();
    $row = (array) entry(5)->first();
    $row['id'] = str_repeat('a', 32);
    unset($row['position']);

    expect(fn () => DB::table('audit_log_entries')->insert($row))->toThrow(UniqueConstraintViolationException::class);
});

it('says what the last run showed, and no more', function (): void {
    fiveEntries();
    expect(statusOf42()->text)->toBe('Not verified');
    app(Verifier::class)->all();
    expect(statusOf42())->state->toBe('verified')->text->toBe('Verified to entry 5 on 24 December 2026.');

    TestApp::$clock->move('+6 days');
    app(Verifier::class)->all(sinceLast: true);
    expect(statusOf42()->text)->toBe('Verified to entry 5 on 30 December 2026.');
    TestApp::$clock->move('+2 days');
    app(Verifier::class)->all(sinceLast: true);
    expect(statusOf42()->text)->toBe('Verified to entry 5 on 1 January 2027. Older entries were last rechecked on 24 December 2026.');
    TestApp::$clock->move('+9 days');
    expect(statusOf42())->state->toBe('stale')->text->toBe('Last verified 9 days ago.');

    entry(2)->update(['body' => '{}']);
    app(Verifier::class)->all();
    expect(statusOf42())->state->toBe('failed')->text->toBe('Verification failed at entry 2 on 10 January 2027 (hash_mismatch).');
    // A quick run may not clear a failure: it would never look at entry 2 again.
    app(Verifier::class)->all(sinceLast: true);
    expect(statusOf42()->state)->toBe('failed');
});

it('does not believe a verification it did not record itself', function (): void {
    fiveEntries();
    entry(2)->update(['body' => '{}']);
    DB::table('audit_log_chains')->where('chain', 't:42')->update(['verified_seq' => 5, 'verified_hash' => entry(5)->value('hash'),
        'verified_at' => '2026-12-24T12:00:00.000000Z', 'verified_full_at' => '2026-12-24T12:00:00.000000Z', 'verified_problem' => null, 'verified_mac' => str_repeat('a', 64)]);

    expect(statusOf42()->text)->toBe('Not verified')
        ->and(app(Verifier::class)->chain('t:42', sinceLast: true))->ok->toBeFalse()->problemSeq->toBe(2);
});

it('continues from the last good entry when asked', function (): void {
    fiveEntries();
    app(Verifier::class)->all();
    AuditLog::audit('n.6');
    $report = app(Verifier::class)->chain('t:42', sinceLast: true);
    expect($report)->ok->toBeTrue()->full->toBeFalse()->checked->toBe(1)->headSeq->toBe(6)->headHash->toBe(entry(6)->value('hash'));

    // The price of the quick run, and why a full one is still needed.
    entry(2)->update(['body' => '{}']);
    expect(app(Verifier::class)->chain('t:42', sinceLast: true)->ok)->toBeTrue()
        ->and(app(Verifier::class)->chain('t:42')->problemSeq)->toBe(2);
});

it('begins again when the chain is pruned under it', function (): void {
    fiveEntries(['fancy-audit-log.limits' => ['verify_page' => 1]]);
    TestApp::$clock->move('+40 days');
    AuditLog::audit('n.6');
    $done = false;
    DB::listen(function (QueryExecuted $q) use (&$done): void {
        // The walk is at its second entry when somebody else prunes.
        if (! $done && str_contains($q->sql, 'audit_log_personal') && in_array(2, $q->bindings, true)) {
            $done = true;
            app()->make(Pruner::class)->prune('t:42', 30);
        }
    });
    $report = app(Verifier::class)->chain('t:42');

    expect($done)->toBeTrue()->and($report->ok)->toBeTrue()->and($report->headSeq)->toBe(7)->and($report->checked)->toBe(2);
});

it('checks in small pages without losing its place', function (): void {
    fiveEntries(['fancy-audit-log.limits' => ['verify_page' => 2]]);

    expect(app(Verifier::class)->chain('t:42'))->ok->toBeTrue()->checked->toBe(5);
});

it('exits non-zero for any problem, and always says what it visited', function (): void {
    fiveEntries();
    [$code, $text] = auditCommand(VerifyCommand::class);
    expect($code)->toBe(0)->and($text)->toContain('Visited 2 chains and 6 entries. 0 with a problem, 0 entries waiting.')->toContain(entry(5)->value('hash'));

    entry(2)->update(['body' => '{}']);
    [$code, $text] = auditCommand(VerifyCommand::class, ['--tenant' => '42']);
    expect($code)->toBe(1)->and($text)->toContain('[t:42] FAILED at entry 2: hash_mismatch.')->toContain('Visited 2 chains');

    expect(auditCommand(VerifyCommand::class, ['--tenant' => 'nobody'])[0])->toBe(1)
        ->and(auditCommand(VerifyCommand::class, ['--tenant' => '42', '--unassigned' => true])[0])->toBe(2)
        ->and(auditCommand(VerifyCommand::class, ['--since-last' => true])[1])->toContain('were not rechecked');
});

it('says so when there is nothing at all', function (): void {
    auditApp();
    [$code, $text] = auditCommand(VerifyCommand::class);

    expect($code)->toBe(0)->and($text)->toContain('Visited 0 chains and 0 entries.')->toContain('its audit tables were emptied');
});

it('seals what waits before it verifies, and reports what it could not seal', function (): void {
    fiveEntries();
    DB::beginTransaction();
    AuditLog::audit('n.6');
    $row = (array) DB::table('audit_log_inbox')->first();
    DB::rollBack();
    DB::table('audit_log_inbox')->insert($row);
    [$code, $text] = auditCommand(VerifyCommand::class);
    expect($code)->toBe(0)->and($text)->toContain('verified to entry 6')->toContain('0 entries waiting');

    DB::table('audit_log_inbox')->insert([...$row, 'position' => 99, 'id' => str_repeat('b', 32)]);
    DB::table('audit_log_chains')->where('chain', 't:42')->update(['mac' => 'x']);
    [$code, $text] = auditCommand(VerifyCommand::class);
    expect($code)->toBe(1)->and($text)->toContain('head_mismatch')->toContain('1 entries wait to join the chain');
});

it('needs an application key', function (): void {
    expect(fn () => new HeadKeys(''))->toThrow(AuditException::class);
});
