<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Console\VerifyCommand;
use FancyAuditLog\Pruner;
use FancyAuditLog\Tests\Support\TestApp;
use FancyAuditLog\Verifier;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;

/** Two entries by person 1, from one address. */
function twoByAda(): void
{
    auditApp()->actor = Actor::person('user', '1', 'Ada');
    auditRequest();
    AuditLog::audit('a.b');
    AuditLog::audit('a.c');
}

function wipe(string ...$chains): void
{
    foreach (['entries', 'chains', 'personal'] as $table) {
        DB::table("audit_log_{$table}")->whereIn('chain', $chains)->delete();
    }
}

it('notices that the platform chain was deleted with a tenant and began again', function (): void {
    $acting = auditApp();
    foreach (['42', '43'] as $acting->tenant) {
        AuditLog::audit('a.b');
    }
    wipe('t:42', 'platform');
    expect(auditProblems())->toBe(['platform' => 'chain_missing', 't:43' => 'opening_missing']);
    $acting->tenant = '44';
    AuditLog::audit('a.b');

    // The new platform chain is perfect, and knows nothing of tenant 43.
    expect(auditProblems())->toBe(['platform' => null, 't:43' => 'opening_missing', 't:44' => null])
        ->and(auditCommand(VerifyCommand::class, ['--tenant' => '43'])[0])->toBe(1);
});

it('checks the platform chain with any single tenant, because it leans on it', function (): void {
    $acting = auditApp();
    AuditLog::audit('a.b');
    DB::table('audit_log_chains')->where('chain', 'platform')->update(['mac' => 'x']);

    expect(auditCommand(VerifyCommand::class, ['--tenant' => '42'])[0])->toBe(1);
});

it('finds rows beside the chain that no entry asked for', function (Closure $tamper, string $problem): void {
    twoByAda();
    $row = (array) DB::table('audit_log_personal')->where('chain', 't:42')->where('seq', 1)->where('slot', 'actor')->first();
    unset($row['id']);
    $tamper($row);

    expect(auditProblems()['t:42'])->toBe($problem);
})->with([
    'a second row for one value' => [fn (array $row) => DB::table('audit_log_personal')->insert([...$row, 'person_id' => '666', 'value' => '{"id":"666","name":"Mallory","type":"user"}']), 'personal_mismatch'],
    'the same row twice' => [fn (array $row) => DB::table('audit_log_personal')->insert($row), 'personal_mismatch'],
    'a row of an entry that is not there' => [fn (array $row) => DB::table('audit_log_personal')->insert([...$row, 'seq' => 9999]), 'personal_mismatch'],
    'a row that names another entry' => [fn () => DB::table('audit_log_personal')->where('seq', 1)->where('slot', 'actor')->update(['entry_id' => str_repeat('a', 32)]), 'personal_mismatch'],
]);

it('finds an erased row that was filed under somebody', function (array $change): void {
    twoByAda();
    AuditLog::erasePerson('user', '1');
    expect(array_filter(auditProblems()))->toBe([]);
    DB::table('audit_log_personal')->where('seq', 1)->where('slot', 'actor')->update($change);

    expect(auditProblems()['t:42'])->toBe('personal_mismatch');
})->with([[['person_id' => 'somebody-else']], [['person_id' => null]], [['person_type' => 'user']], [['salt' => str_repeat('a', 64)]], [['entry_id' => str_repeat('a', 32)]]]);

it('finds a person id put on a row that was to keep none', function (): void {
    auditApp(['fancy-audit-log.erasure.pseudonym' => false])->actor = Actor::person('user', '1');
    AuditLog::audit('a.b');
    AuditLog::erasePerson('user', '1');
    expect(array_filter(auditProblems()))->toBe([]);
    DB::table('audit_log_personal')->update(['person_id' => 'somebody']);

    expect(auditProblems()['t:42'])->toBe('personal_mismatch');
});

it('checks everything again after a recorded failure', function (): void {
    twoByAda();
    AuditLog::audit('a.d');
    $good = DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', 2)->value('body');
    DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', 2)->update(['body' => '{}']);
    app(Verifier::class)->all();
    DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', 2)->update(['body' => $good]);

    expect(app(Verifier::class)->chain('t:42', sinceLast: true))->ok->toBeTrue()->full->toBeTrue()->checked->toBe(3);
});

it('protects the date of the last full run', function (): void {
    $acting = auditApp();
    $acting->readable = ['42'];
    AuditLog::audit('a.b');
    app(Verifier::class)->all();
    DB::table('audit_log_chains')->update(['verified_full_at' => '2030-01-01T00:00:00.000000Z']);

    expect(AuditLog::forTenant('42')->verification()->text)->toBe('Not verified');
});

it('begins again when values are erased under it', function (): void {
    auditApp(['fancy-audit-log.limits' => ['verify_page' => 1]])->actor = Actor::person('user', '1');
    foreach (range(1, 4) as $n) {
        AuditLog::audit("n.{$n}");
    }
    $done = false;
    DB::listen(function (QueryExecuted $q) use (&$done): void {
        if (! $done && str_contains($q->sql, 'audit_log_personal') && in_array(2, $q->bindings, true)) {
            $done = true;
            AuditLog::erasePerson('user', '1');
        }
    });

    expect(app(Verifier::class)->chain('t:42'))->ok->toBeTrue()->erased->toBe(4)->and($done)->toBeTrue();
});

it('lets one busy chain spoil only its own result', function (): void {
    $acting = auditApp(['fancy-audit-log.limits' => ['verify_page' => 1, 'verify_restarts' => 1]]);
    foreach (['1', '2'] as $acting->tenant) {
        foreach (range(1, 9) as $n) {
            AuditLog::audit("n.{$n}");
            TestApp::$clock->move('+1 day');
        }
    }
    $days = [15, 13, 11];
    $inside = false;
    DB::listen(function (QueryExecuted $q) use (&$days, &$inside): void {
        // Each time tenant 1 is read, somebody prunes past the place the reader has come to.
        if (! $inside && $days !== [] && in_array('t:1', $q->bindings, true) && str_contains($q->sql, 'audit_log_personal') && str_contains($q->sql, 'between')) {
            $inside = true;
            app()->make(Pruner::class)->prune('t:1', array_shift($days));
            $inside = false;
        }
    });

    expect(auditProblems())->toBe(['platform' => null, 't:1' => 'moved_during_run', 't:2' => null]);
});

it('reads the platform chain once to prune many tenants', function (): void {
    $reads = [];
    foreach ([3, 12] as $tenants) {
        $acting = auditApp(['fancy-audit-log.prune.days' => 1, 'fancy-audit-log.limits' => ['verify_page' => 500]]);
        for ($i = 0; $i < $tenants; $i++) {
            $acting->tenant = "x{$i}";
            AuditLog::audit('a.b');
        }
        TestApp::$clock->move('+3 days');
        $n = 0;
        DB::listen(function (QueryExecuted $q) use (&$n): void {
            $n += str_contains($q->sql, 'audit_log_entries') && in_array('platform', $q->bindings, true) ? 1 : 0;
        });
        auditCommand(FancyAuditLog\Laravel\Console\PruneCommand::class);
        $reads[] = $n;
    }

    expect($reads[1])->toBe($reads[0]);
});
