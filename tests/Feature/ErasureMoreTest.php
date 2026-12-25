<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\AuditException;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Compliance\AuditLogRegistrant;
use FancyAuditLog\Pruner;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\TestApp;
use FancyCompliance\DataRights\ErasurePlan;
use FancyCompliance\DataRights\ExportWriter;
use FancyCompliance\DataRights\SubjectKeys;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;

/** Everything an error tracker would send: messages, causes and arguments. */
function everythingIn(Throwable $e): string
{
    $text = '';
    for (; $e !== null; $e = $e->getPrevious()) {
        $text .= $e;
        foreach ($e->getTrace() as $frame) {
            foreach ($frame['args'] ?? [] as $arg) {
                $text .= $arg instanceof Throwable ? $arg->getMessage() : (is_object($arg) ? '' : json_encode($arg, JSON_PARTIAL_OUTPUT_ON_ERROR));
            }
        }
    }

    return $text;
}

/** Makes the next matching statement fail as a database does: with every value in the message. */
function breakOn(string $verb, string $table): void
{
    DB::listen(function (QueryExecuted $q) use ($verb, $table): void {
        if (str_starts_with($q->sql, $verb) && str_contains($q->sql, $table)) {
            throw new Illuminate\Database\QueryException('main', $q->sql, $q->bindings, new PDOException('disk full'));
        }
    });
}

function ada(): Actor
{
    return Actor::person('user', 'person-7001', 'Ada Example');
}

it('lets no personal value out through a database error', function (string $verb, string $table, Closure $do): void {
    $acting = auditApp();
    $acting->readable = ['42'];
    $acting->actor = ada();
    auditRequest('203.0.113.77');
    AuditLog::audit('a.a', Subject::of('user', 'person-7001'));
    leaveWaiting(fn () => AuditLog::audit('a.b'));
    TestApp::$clock->move('+40 days');
    $salts = DB::table('audit_log_personal')->pluck('salt')->all();
    breakOn($verb, $table);
    $caught = null;
    try {
        $do();
    } catch (Throwable $e) {
        $caught = $e;
    }
    expect($caught)->toBeInstanceOf(AuditException::class);
    $said = everythingIn($caught).implode('', array_map(everythingIn(...), TestApp::$reported->all));
    expect($said)->not->toContain('person-7001')->not->toContain('Ada Example')->not->toContain('203.0.113.77');
    foreach ($salts as $salt) {
        expect($said)->not->toContain($salt);
    }
})->with([
    'erasing, while sealing' => ['insert', 'audit_log_personal', fn () => AuditLog::erasePerson('user', 'person-7001')],
    'erasing, while clearing' => ['update', 'audit_log_personal', fn () => AuditLog::erasePerson('user', 'person-7001')],
    'erasing, while looking' => ['select', 'audit_log_personal', fn () => AuditLog::erasePerson('user', 'person-7001')],
    'pruning' => ['delete', 'audit_log_personal', fn () => app(Pruner::class)->prune('t:42', 30)],
    'reading' => ['select', 'audit_log_entries', fn () => AuditLog::forTenant('42')->subject('user', 'person-7001')->page()],
    'exporting' => ['select', 'audit_log_personal', fn () => new AuditLogRegistrant()->export(SubjectKeys::of(['user' => 'person-7001']), new ExportWriter())],
    'writing' => ['insert', 'audit_log_inbox', fn () => AuditLog::audit('a.c')],
    'correcting' => ['select', 'audit_log_entries', fn () => AuditLog::correct(str_repeat('a', 32), ['note' => 'Ada Example'])],
]);

it('erases what it can past a damaged chain, and cannot be taken for complete', function (): void {
    $acting = auditApp();
    $acting->actor = ada();
    foreach (['1', '2', '3'] as $acting->tenant) {
        AuditLog::audit('a.a');
    }
    DB::table('audit_log_chains')->where('chain', 't:2')->update(['mac' => 'x']);
    // Something waits there too, so that sealing meets the damage first.
    $acting->tenant = '2';
    AuditLog::audit('a.b');
    try {
        AuditLog::erasePerson('user', 'person-7001');
        $this->fail('it said nothing');
    } catch (AuditException $e) {
        expect($e)->toBeInstanceOf('FancyAuditLog\ErasureIncomplete')
            ->and($e->getMessage())->toContain('NOT complete')->toContain('t:2')->not->toContain('person-7001')
            ->and($e->erasure->values)->toBe(2)->and(array_keys($e->erasure->failed))->toBe(['t:2'])->and($e->erasure->complete())->toBeFalse();
    }
    expect(DB::table('audit_log_personal')->whereNotNull('value')->pluck('chain')->unique()->all())->toBe(['t:2']);

    // Through fancy-compliance it is a failed registrant, which that package runs again.
    expect(fn () => new AuditLogRegistrant()->erase(SubjectKeys::of(['user' => 'person-7001']), new ErasurePlan(str_repeat('a', 64))))->toThrow('FancyAuditLog\ErasureIncomplete');
});

it('does not call an erasure complete while a refused row may hold the person', function (): void {
    auditApp()->actor = ada();
    AuditLog::audit('a.a');
    leaveWaiting(fn () => AuditLog::audit('a.b'));
    DB::table('audit_log_inbox')->update(['saved_at' => 'x']);
    $row = DB::table('audit_log_inbox')->value('position');
    expect(fn () => AuditLog::erasePerson('user', 'person-7001'))->toThrow('FancyAuditLog\ErasureIncomplete', 'audit-log:resolve');
    auditCommand('FancyAuditLog\Laravel\Console\ResolveCommand', ['row' => (string) $row, '--delete' => true]);

    expect(AuditLog::erasePerson('user', 'person-7001')->complete())->toBeTrue()->and(auditEverything())->not->toContain('person-7001');
});

it('clears an entry that was still uncommitted when its person was erased', function (bool $pseudonym): void {
    $acting = auditApp(['fancy-audit-log.erasure.pseudonym' => $pseudonym]);
    $acting->actor = ada();
    auditRequest('203.0.113.77');
    AuditLog::audit('a.a');
    DB::beginTransaction();
    AuditLog::audit('late.done', payload: ['email' => 'ada@example.com']);
    $row = (array) DB::table('audit_log_inbox')->first();
    DB::rollBack();
    AuditLog::erasePerson('user', 'person-7001');
    // Now the other transaction commits.
    DB::table('audit_log_inbox')->insert($row);
    TestApp::$clock->move('+1 hour');
    $acting->actor = null;
    AuditLog::audit('next.done');

    expect(auditEvents())->toBe(['a.a', 'audit_log.personal_erased', 'late.done', 'next.done', 'audit_log.personal_erased'])
        ->and(auditEverything())->not->toContain('person-7001')->not->toContain('Ada')->not->toContain('ada@example.com')
        ->and(DB::table('audit_log_personal')->whereNull('value')->distinct()->count('person_id'))->toBe($pseudonym ? 1 : 0)
        ->and(array_filter(auditProblems()))->toBe([]);
})->with([true, false]);

it('records what an erased person does later, under their name', function (): void {
    auditApp()->actor = ada();
    AuditLog::audit('a.a');
    AuditLog::erasePerson('user', 'person-7001');
    TestApp::$clock->move('+1 hour');
    AuditLog::audit('b.b');
    expect(DB::table('audit_log_personal')->whereNotNull('value')->pluck('person_id')->all())->toBe(['person-7001'])
        // The list itself may not say who was erased.
        ->and(json_encode(DB::table('audit_log_erased')->get()))->not->toContain('person-7001');
    // Nor may somebody without the key stretch the time it covers.
    DB::table('audit_log_erased')->update(['erased_at' => '2099-01-01T00:00:00.000000Z']);
    AuditLog::audit('c.c');
    expect(DB::table('audit_log_personal')->whereNotNull('value')->count())->toBe(2);
});

it('looks again once the transaction round an erasure has ended', function (): void {
    $acting = auditApp();
    $acting->actor = ada();
    AuditLog::audit('a.a');
    DB::transaction(function () use ($acting): void {
        new AuditLogRegistrant()->erase(SubjectKeys::of(['user' => 'person-7001']), new ErasurePlan(str_repeat('a', 64)));
        // Another process seals one now. It cannot see an erasure that has not been committed.
        DB::table('audit_log_erased')->delete();
        $acting->tenant = '77';
        AuditLog::audit('b.b');
        app(FancyAuditLog\Sealer::class)->seal('t:77');
    });

    expect(auditEverything())->not->toContain('person-7001')->and(array_filter(auditProblems()))->toBe([]);
});

it('does not hold a person\'s whole history in memory', function (): void {
    auditApp(['fancy-audit-log.limits' => ['erase_batch' => 3, 'page' => 2, 'page_max' => 2]])->actor = ada();
    auditRequest();
    foreach (range(1, 5) as $n) {
        AuditLog::audit("n.{$n}");
    }
    $most = 0;
    DB::connection()->getEventDispatcher()->listen(Illuminate\Database\Events\StatementPrepared::class, fn () => null);
    DB::listen(function (QueryExecuted $q) use (&$most): void {
        if (str_starts_with($q->sql, 'select') && str_contains($q->sql, 'person_id') && ! str_contains($q->sql, 'limit') && ! str_contains($q->sql, 'count(') && ! str_contains($q->sql, 'distinct')) {
            $most++;
        }
    });
    $writer = new ExportWriter();
    new AuditLogRegistrant()->export(SubjectKeys::of(['user' => 'person-7001']), $writer);
    expect(array_map(count(...), $writer->sections))->toBe(['entries-0001' => 2, 'entries-0002' => 2, 'entries-0003' => 1]);
    $done = AuditLog::erasePerson('user', 'person-7001');

    expect($done)->values->toBe(15)->entries->toBe(5)->and($most)->toBe(0)->and(array_filter(auditProblems()))->toBe([]);
});

it('returns a bounded number of corrections, and says how many there are', function (): void {
    $acting = auditApp(['fancy-audit-log.limits' => ['corrections' => 2]]);
    $acting->readable = ['42'];
    $id = AuditLog::audit('a.a');
    $made = array_map(fn (int $n) => AuditLog::correct($id, ['n' => $n]), range(1, 4));

    expect(AuditLog::forTenant('42')->find($id))->correctedBy->toBe([$made[2], $made[3]])->correctionCount->toBe(4);
});

it('clears an entry that is committed while its person is being erased', function (string $during): void {
    auditApp()->actor = ada();
    AuditLog::audit('a.a');
    $row = leaveWaiting(fn () => AuditLog::audit('late.done'));
    DB::table('audit_log_inbox')->delete();
    $armed = true;
    DB::listen(function (QueryExecuted $q) use (&$armed, $row, $during): void {
        // MySQL quotes a column with backticks, the others with double quotes.
        if ($armed && str_starts_with($q->sql, 'select') && str_contains(strtr($q->sql, '`', '"'), $during)) {
            $armed = false;
            DB::table('audit_log_inbox')->insert($row);
        }
    });
    AuditLog::erasePerson('user', 'person-7001');
    TestApp::$clock->move('+1 hour');
    app(FancyAuditLog\Sealer::class)->sealAll('t:42');

    expect($armed)->toBeFalse()->and(auditEvents())->toContain('late.done')
        ->and(auditEverything())->not->toContain('person-7001')->and(array_filter(auditProblems()))->toBe([]);
})->with(['before its chains are looked up' => ['distinct'], 'while its values are cleared' => ['"slot"']]);
