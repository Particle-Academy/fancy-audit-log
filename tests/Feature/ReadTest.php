<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\AuditReadDenied;
use FancyAuditLog\AuditReadPolicy;
use FancyAuditLog\AuditRefused;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Support\Facades\DB;

it('refuses every read on a fresh install, and names what to configure', function (Closure $read): void {
    TestApp::boot();

    expect($read)->toThrow(AuditReadDenied::class, AuditReadPolicy::class);
})->with([[fn () => AuditLog::forTenant('42')], [fn () => AuditLog::unassigned()], [fn () => AuditLog::acrossTenants()]]);

it('never reads a missing tenant as every tenant', function (mixed $tenant): void {
    $acting = auditApp();
    $acting->readable = ['', '42'];
    $acting->across = true;
    AuditLog::audit('invoice.paid');

    expect(fn () => AuditLog::forTenant($tenant)->page())->toThrow(AuditRefused::class);
})->with([[null], [''], [' ']]);

it('asks the policy about this tenant and this reader', function (): void {
    $acting = auditApp();
    $acting->readable = ['42'];
    $acting->actor = Actor::person('user', 7);
    AuditLog::audit('invoice.paid');
    $acting->tenant = '43';
    AuditLog::audit('invoice.sent');

    expect(array_column(AuditLog::forTenant(42)->page()->entries, 'event'))->toBe(['invoice.paid'])
        ->and($acting->asked->id)->toBe('7')
        ->and(fn () => AuditLog::forTenant('43'))->toThrow(AuditReadDenied::class)
        ->and(fn () => AuditLog::forTenant('*'))->toThrow(AuditReadDenied::class)
        // One tenant never implies all of them, nor the entries nobody could place.
        ->and(fn () => AuditLog::acrossTenants())->toThrow(AuditReadDenied::class)
        ->and(fn () => AuditLog::unassigned())->toThrow(AuditReadDenied::class);
});

it('reads the unassigned chain only when asked for it', function (): void {
    $acting = auditApp();
    [$acting->across, $acting->tenant] = [true, null];
    AuditLog::audit('job.ran');

    expect(array_column(AuditLog::unassigned()->page()->entries, 'event'))->toBe(['job.ran']);
});

it('fills in what still exists and names what does not', function (): void {
    $acting = auditApp();
    $acting->readable = ['42'];
    $acting->actor = Actor::person('user', 7, 'Ada Example');
    auditRequest();
    AuditLog::audit('invoice.sent', Subject::of('user', 9), ['to' => ['a.b' => [['email' => 'grace@example.com']]], 'name' => ['first' => 'Grace'], 'token' => 'x']);
    [$entry] = AuditLog::forTenant('42')->page()->entries;
    $entry = json_decode(json_encode($entry));

    expect($entry->actor)->id->toBe('7')->name->toBe('Ada Example')->type->toBe('user')
        ->and($entry->network->ip->value)->toBe('203.0.113.7')->and($entry->network->userAgent->value)->toBe('Example/1.0')
        ->and($entry->subject->id)->toBe('9')
        ->and($entry->payload->to->{'a.b'}[0]->email)->toBe('grace@example.com')->and($entry->payload->name->first)->toBe('Grace')
        ->and($entry->payload->token)->toBe('[redacted]')->and($entry->redacted)->toBe(['token'])
        ->and($entry)->erased->toBe([])->missing->toBe([])->damaged->toBeFalse()->hash->toBe(DB::table('audit_log_entries')->where('chain', 't:42')->value('hash'));

    AuditLog::erasePerson('user', 9);
    DB::table('audit_log_personal')->where('slot', 'ip')->delete();
    $entry = json_decode(json_encode(AuditLog::forTenant('42')->page()->entries[1]));
    expect($entry->erased)->toEqualCanonicalizing(['subject', 'payload:name', 'payload:to.a\.b.0.email'])->and($entry->missing)->toBe(['ip'])
        ->and($entry->subject->id)->toBeNull()->and($entry->payload->name)->toBe('[personal]')->and($entry->actor->name)->toBe('Ada Example');
});

it('shows the body, whatever a search column says', function (): void {
    $acting = auditApp();
    $acting->readable = ['42'];
    $id = AuditLog::audit('invoice.paid', outcome: 'failed');
    DB::table('audit_log_entries')->where('id', $id)->update(['event' => 'invoice.sent', 'outcome' => 'succeeded']);

    expect(AuditLog::forTenant('42')->event('invoice.sent')->page()->entries[0])->event->toBe('invoice.paid')->outcome->toBe('failed');
});

it('shows a page that holds a damaged entry', function (): void {
    $acting = auditApp();
    $acting->readable = ['42'];
    $id = AuditLog::audit('one.done');
    AuditLog::audit('two.done');
    DB::table('audit_log_entries')->where('id', $id)->update(['body' => 'nonsense']);
    $entries = AuditLog::forTenant('42')->page()->entries;

    expect($entries[0]['event'])->toBe('two.done')->and($entries[1])->id->toBe($id)->damaged->toBeTrue();
});

it('filters', function (): void {
    $acting = auditApp();
    $acting->readable = ['42'];
    $acting->actor = Actor::person('user', 7);
    AuditLog::audit('a.done', Subject::of('invoice', 1));
    TestApp::$clock->move('+1 hour');
    $acting->actor = Actor::agent('agent-3');
    AuditLog::audit('b.done', Subject::of('user', 9), outcome: 'failed');
    TestApp::$clock->move('+1 hour');
    $acting->actor = Actor::person('user', 9);
    AuditLog::approve('c.done', Subject::of('invoice', 2));
    $events = fn (FancyAuditLog\AuditQuery $q): array => array_column($q->page()->entries, 'event');
    $log = AuditLog::forTenant('42');

    expect($events($log))->toBe(['c.done', 'b.done', 'a.done'])
        ->and($events($log->event('b.done')))->toBe(['b.done'])
        ->and($events($log->actor(Actor::person('user', 7))))->toBe(['a.done'])
        ->and($events($log->actor(Actor::agent('agent-3'))))->toBe(['b.done'])
        ->and($events($log->actorKind('person')))->toBe(['c.done', 'a.done'])
        ->and($events($log->subject('invoice')))->toBe(['c.done', 'a.done'])
        ->and($events($log->subject('invoice', 1)))->toBe(['a.done'])
        ->and($events($log->subject('user', 9)))->toBe(['b.done'])
        ->and($events($log->outcome('failed')))->toBe(['b.done'])
        ->and($events($log->act('approval')))->toBe(['c.done'])
        ->and($events($log->from(new DateTimeImmutable('2026-12-24 13:00:00 UTC'))->until(new DateTimeImmutable('2026-12-24 14:00:00 UTC'))))->toBe(['b.done'])
        ->and(fn () => $log->outcome('fine'))->toThrow(AuditRefused::class)
        ->and(fn () => $log->act('fine'))->toThrow(AuditRefused::class)
        ->and(fn () => $log->actorKind('fine'))->toThrow(AuditRefused::class);
});

it('pages by number in one chain, newest first', function (): void {
    $acting = auditApp(['fancy-audit-log.limits' => ['page' => 2, 'page_max' => 3]]);
    $acting->readable = ['42'];
    foreach (range(1, 5) as $n) {
        AuditLog::audit("n.{$n}");
        // The clock goes back. The number is the only order.
        TestApp::$clock->move('-1 minute');
    }
    $log = AuditLog::forTenant('42');
    $first = $log->page();
    $second = $log->page($first->nextCursor);
    $third = $log->page($second->nextCursor);

    expect(array_column([...$first->entries, ...$second->entries, ...$third->entries], 'event'))->toBe(['n.5', 'n.4', 'n.3', 'n.2', 'n.1'])
        ->and($third->nextCursor)->toBeNull()
        ->and($log->perPage(1000)->page()->entries)->toHaveCount(3)
        ->and(fn () => $log->perPage(0))->toThrow(AuditRefused::class)
        ->and(fn () => $log->page('-1'))->toThrow(AuditRefused::class)
        ->and(fn () => $log->page('1 or 1=1'))->toThrow(AuditRefused::class);
});

it('pages by time and id across tenants', function (): void {
    $acting = auditApp();
    $acting->across = true;
    foreach (['42', '43', '42', '43'] as $n => $tenant) {
        $acting->tenant = $tenant;
        AuditLog::audit("n.{$n}");
        if ($n > 0) {
            TestApp::$clock->move('+1 second');
        }
    }
    $log = AuditLog::acrossTenants()->actorKind('unknown')->perPage(1);
    $seen = [];
    for ($cursor = null; ; ) {
        $page = $log->page($cursor);
        $seen = [...$seen, ...array_column($page->entries, 'event')];
        if (($cursor = $page->nextCursor) === null) {
            break;
        }
    }
    // Two entries share a time, so their ids decide.
    expect(array_slice($seen, 0, 2))->toBe(['n.3', 'n.2'])->and(array_slice($seen, 2))->toEqualCanonicalizing(['n.0', 'n.1'])
        ->and(fn () => $log->page('5'))->toThrow(AuditRefused::class)
        ->and(fn () => $log->verification())->toThrow(AuditRefused::class);
});
