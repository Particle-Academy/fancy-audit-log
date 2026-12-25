<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\AuditRefused;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Pruner;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Support\Facades\DB;

it('adds a correction with the current actor and leaves the original alone', function (): void {
    $acting = auditApp();
    $acting->actor = Actor::person('user', 7);
    $id = AuditLog::audit('invoice.paid', Subject::of('invoice', 981), ['amount' => 100]);
    $before = auditRow($id);
    $acting->actor = Actor::person('user', 8);
    $correction = auditBody(AuditLog::correct($id, ['amount' => 90]));

    expect(auditRow($id))->toBe($before)
        ->and($correction)->act->toBe('correction')->corrects->toBe($id)->event->toBe('invoice.paid')
        ->and($correction->subject->id)->toBe('981')->and($correction->payload->amount)->toBe(90)
        ->and(DB::table('audit_log_personal')->where('seq', 2)->value('person_id'))->toBe('8');
});

it('keeps the person a corrected entry was about, unless erased', function (): void {
    auditApp();
    $id = AuditLog::audit('user.updated', Subject::of('user', 9));
    AuditLog::correct($id, ['n' => 1]);
    expect(DB::table('audit_log_personal')->where('slot', 'subject')->pluck('person_id')->all())->toBe(['9', '9']);

    AuditLog::erasePerson('user', 9);
    $body = auditBody(AuditLog::correct($id, ['n' => 2]));
    expect($body->subject)->toEqual((object) ['digest' => null, 'id' => null, 'type' => 'user'])
        ->and(array_filter(auditProblems()))->toBe([]);
});

it('links a correction of a correction to the original', function (): void {
    auditApp();
    $id = AuditLog::audit('invoice.paid');
    $second = AuditLog::correct($id, ['n' => 1]);

    expect(auditBody(AuditLog::correct($second, ['n' => 2]))->corrects)->toBe($id);
});

it('corrects an entry of the same open transaction', function (): void {
    auditApp();
    $ids = DB::transaction(fn (): array => [$id = AuditLog::audit('user.updated', Subject::of('user', 9)), AuditLog::correct($id, ['n' => 1])]);

    expect(auditBody($ids[1])->corrects)->toBe($ids[0])
        ->and(DB::table('audit_log_personal')->where('slot', 'subject')->pluck('person_id')->all())->toBe(['9', '9']);
});

it('refuses to correct what is not there, not ours or not an app entry', function (Closure $id): void {
    $acting = auditApp();
    $target = $id($acting);

    expect(fn () => AuditLog::correct($target, ['n' => 1]))->toThrow(AuditRefused::class);
})->with([
    'nothing' => [fn () => str_repeat('a', 32)],
    'not an id' => [fn () => "' or 1=1"],
    'another tenant' => [function ($acting): string {
        $acting->tenant = '43';
        $id = AuditLog::audit('invoice.paid');
        $acting->tenant = '42';

        return $id;
    }],
    'a maintenance entry' => [function (): string {
        AuditLog::audit('user.updated', Subject::of('user', 9));
        AuditLog::erasePerson('user', 9);

        return DB::table('audit_log_entries')->where('event', 'audit_log.personal_erased')->value('id');
    }],
]);

it('shows the correction on the original, wherever it is, and a pruned original on the correction', function (): void {
    $acting = auditApp();
    $acting->readable = ['42'];
    $id = AuditLog::audit('invoice.paid');
    TestApp::$clock->move('+40 days');
    foreach (range(1, 3) as $n) {
        AuditLog::audit('other.done');
    }
    $correction = AuditLog::correct($id, ['n' => 1]);
    $log = AuditLog::forTenant('42')->perPage(2);
    $last = $log->page($log->page($log->page()->nextCursor)->nextCursor);

    expect($last->entries)->toHaveCount(1)->and($last->entries[0])->id->toBe($id)->correctedBy->toBe([$correction]);

    app(Pruner::class)->prune('t:42', 30);
    expect(AuditLog::forTenant('42')->find($correction))->correctsPruned->toBeTrue()->corrects->toBe($id)
        ->and(array_filter(auditProblems()))->toBe([]);
});
