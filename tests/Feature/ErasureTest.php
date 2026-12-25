<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\Eraser;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Compliance\AuditLogRegistrant;
use FancyAuditLog\Subject;
use FancyCompliance\DataRights\DataRightsManager;
use FancyCompliance\DataRights\ErasurePlan;
use FancyCompliance\DataRights\ExportWriter;
use FancyCompliance\DataRights\SubjectKeys;
use Illuminate\Support\Facades\DB;

/** Person 7001 acts for two tenants, and once on person 7002. Nothing else names them. */
function twoPeople(array $config = []): void
{
    $acting = auditApp($config);
    auditRequest('203.0.113.77', 'Planted/1.0');
    $acting->actor = Actor::person('user', 'person-7001', 'Ada Example');
    AuditLog::audit('invoice.sent', Subject::of('invoice', 1), ['email' => 'ada@example.com']);
    AuditLog::audit('user.updated', Subject::of('user', 'person-7002'), ['email' => 'grace@example.com']);
    $acting->tenant = '43';
    AuditLog::audit('invoice.sent');
    $acting->actor = Actor::agent('agent-3', Actor::person('user', 'person-7001', 'Ada Example'));
    AuditLog::audit('invoice.sent');
}

it('takes a person out of every chain, and every chain still verifies', function (): void {
    twoPeople();
    $done = AuditLog::erasePerson('user', 'person-7001', 'request-1');

    expect($done)->values->toBe(13)->entries->toBe(4)
        ->and(auditEverything())->not->toContain('person-7001')->not->toContain('Ada')->not->toContain('ada@')
        ->not->toContain('203.0.113.77')->not->toContain('Planted/1.0')
        // The other person is still there.
        ->toContain('person-7002')->toContain('grace@example.com')
        ->and(array_filter(auditProblems()))->toBe([])
        ->and(DB::table('audit_log_personal')->whereNull('value')->whereNotNull('salt')->count())->toBe(0)
        ->and(DB::table('audit_log_entries')->where('event', Eraser::ERASED)->pluck('chain')->sort()->values()->all())->toBe(['t:42', 't:43']);
    $entry = json_decode(DB::table('audit_log_entries')->where('chain', 't:42')->where('event', Eraser::ERASED)->value('body'));
    expect($entry->payload)->request->toBe('request-1')->values->toBe(7)
        ->and($entry->payload->seqs)->toEqual((object) ['actor' => '1-2', 'ip' => '1-2', 'payload' => '1', 'userAgent' => '1-2']);
});

it('can be repeated', function (): void {
    twoPeople();
    AuditLog::erasePerson('user', 'person-7001');
    $count = DB::table('audit_log_entries')->count();

    expect(AuditLog::erasePerson('user', 'person-7001'))->values->toBe(0)
        ->and(AuditLog::erasePerson('user', 'nobody'))->values->toBe(0)
        ->and(DB::table('audit_log_entries')->count())->toBe($count);
});

it('keeps one keyed pseudonym, or none at all', function (bool $keep): void {
    twoPeople(['fancy-audit-log.erasure.pseudonym' => $keep]);
    AuditLog::erasePerson('user', 'person-7001');
    $ids = DB::table('audit_log_personal')->whereNull('value')->distinct()->pluck('person_id')->all();

    expect($ids)->toHaveCount(1);
    $keep ? expect($ids[0])->toMatch('/^[0-9a-f]{64}$/')->not->toBe(hash('sha256', 'person-7001')) : expect($ids[0])->toBeNull();
})->with([true, false]);

it('names every value it clears, however many entries that takes', function (): void {
    twoPeople(['fancy-audit-log.limits' => ['erase_batch' => 2]]);
    AuditLog::erasePerson('user', 'person-7001');

    expect(DB::table('audit_log_entries')->where('chain', 't:42')->where('event', Eraser::ERASED)->count())->toBe(2)
        ->and(array_filter(auditProblems()))->toBe([]);
});

it('does not let one erasure entry cover another value', function (): void {
    twoPeople();
    AuditLog::erasePerson('user', 'person-7001');
    $id = DB::table('audit_log_entries')->where('chain', 't:42')->where('event', Eraser::ERASED)->value('id');
    // Entry 2 lost its actor. That says nothing about its subject, nor about entry 3's address.
    DB::table('audit_log_personal')->where('chain', 't:42')->where('seq', 2)->where('slot', 'subject')->update(['value' => null, 'salt' => null, 'erased_by' => $id]);

    expect(auditProblems()['t:42'])->toBe('personal_missing');
});

it('erases what still waits to be sealed', function (): void {
    twoPeople();
    DB::transaction(function (): void {
        AuditLog::audit('late.done');
        expect(DB::table('audit_log_inbox')->count())->toBe(1);
        AuditLog::erasePerson('user', 'person-7001');
    });

    expect(auditEverything())->not->toContain('person-7001')->and(array_filter(auditProblems()))->toBe([]);
});

it('leaves a chain that verifies wherever it is stopped', function (int $batch): void {
    for ($stop = 1; ; $stop++) {
        twoPeople(['fancy-audit-log.limits' => ['erase_batch' => $batch]]);
        [$seen, $armed] = [0, true];
        DB::listen(function () use (&$seen, &$armed, $stop): void {
            if ($armed && ++$seen === $stop) {
                throw new RuntimeException('stopped');
            }
        });
        try {
            AuditLog::erasePerson('user', 'person-7001');
            $stopped = false;
        } catch (Throwable) {
            $stopped = true;
        }
        $armed = false;
        if (! $stopped) {
            break;
        }
        expect(array_filter(auditProblems()))->toBe([], "stopped at statement {$stop}");
        AuditLog::erasePerson('user', 'person-7001');
        expect(auditEverything())->not->toContain('person-7001')->and(array_filter(auditProblems()))->toBe([]);
    }
    expect($stop)->toBeGreaterThan(10);
})->with(['in one batch' => [500], 'in batches smaller than an entry' => [2]]);

it('joins fancy-compliance, unless switched off', function (bool $on): void {
    auditApp(['fancy-audit-log.compliance.enabled' => $on]);
    $keys = array_map(fn ($r) => $r->key(), app(DataRightsManager::class)->registrants());

    expect(in_array(AuditLogRegistrant::KEY, $keys, true))->toBe($on);
})->with([true, false]);

it('counts, exports and erases for fancy-compliance', function (): void {
    twoPeople();
    $registrant = new AuditLogRegistrant();
    $keys = SubjectKeys::of(['user' => 'person-7001']);
    expect($registrant->holds($keys))->toBe(13)->and($registrant->holds(SubjectKeys::of(['member' => 'person-7001'])))->toBe(0)
        ->and($registrant->version())->toBeString()->not->toBe('');

    $written = [];
    $plan = new ErasurePlan(str_repeat('a', 64));
    DB::transaction(fn () => $registrant->erase($keys, $plan));

    expect($plan->toArray())->anonymised->toBe(['audit_log_personal' => 13])
        ->and($plan->toArray()['retained'])->toBe([['table' => 'audit_log_entries', 'rows' => 4, 'reason' => AuditLogRegistrant::RETAIN_REASON, 'rekeyed' => false]])
        ->and($registrant->holds($keys))->toBe(0)
        ->and(DB::table('audit_log_personal')->whereNull('value')->distinct()->pluck('person_id')->all())->toBe([str_repeat('a', 64)])
        ->and(auditEverything())->not->toContain('person-7001')
        ->and(array_filter(auditProblems()))->toBe([]);
});

it('exports a person\'s entries with nobody else\'s values', function (): void {
    twoPeople();
    $writer = new ExportWriter();
    new AuditLogRegistrant()->export(SubjectKeys::of(['user' => 'person-7001']), $writer);
    $text = json_encode($writer->sections, JSON_UNESCAPED_SLASHES);

    expect(array_merge(...array_values($writer->sections)))->toHaveCount(4);
    expect($text)->toContain('person-7001')->toContain('203.0.113.77')
        // It is the invoice's address or Ada's: nobody said.
        ->not->toContain('ada@example.com')->not->toContain('person-7002')->not->toContain('grace@example.com');
});
