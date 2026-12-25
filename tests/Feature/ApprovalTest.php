<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\AuditRefused;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Subject;
use Illuminate\Support\Facades\DB;

function person(string $id = '7'): Actor
{
    return Actor::person('user', $id);
}

/** An agent's action that relies on `$approval`, and what the log made of the link. */
function linked(FancyAuditLog\Tests\Support\Acting $acting, ?string $approval, string $event = 'invoice.voided', ?Subject $subject = null): stdClass
{
    $acting->actor = Actor::agent('agent-3', person());

    return auditBody(AuditLog::audit($event, $subject ?? Subject::of('invoice', 981), approval: $approval))->approval;
}

it('verifies a link to an approval by a person', function (Subject $subject): void {
    $acting = auditApp();
    $acting->actor = person();
    $id = AuditLog::approve('invoice.voided', $subject);
    expect(auditBody($id)->act)->toBe('approval');

    expect(linked($acting, $id, subject: $subject))->toEqual((object) ['id' => $id, 'reason' => null, 'status' => 'verified']);
})->with(['a thing' => [Subject::of('invoice', 981)], 'a person, whose id is not in either body' => [Subject::of('user', 9)]]);

it('rejects a bad link, says why, and keeps the entry', function (Closure $make, string $reason): void {
    $acting = auditApp();
    $acting->actor = person();

    expect(linked($acting, $make($acting)))->reason->toBe($reason)->status->toBe('rejected');
})->with([
    'no such entry' => [fn () => str_repeat('a', 32), 'not_found'],
    'not an id' => [fn () => 'yes, approved', 'malformed'],
    'an action' => [fn () => AuditLog::audit('invoice.voided', Subject::of('invoice', 981)), 'not_an_approval'],
    'another event' => [fn () => AuditLog::approve('invoice.sent', Subject::of('invoice', 981)), 'other_event'],
    'another subject' => [fn () => AuditLog::approve('invoice.voided', Subject::of('invoice', 982)), 'other_subject'],
    'no subject' => [fn () => AuditLog::approve('invoice.voided'), 'other_subject'],
    'another tenant' => [function ($acting): string {
        $acting->tenant = '43';
        $id = AuditLog::approve('invoice.voided', Subject::of('invoice', 981));
        $acting->tenant = '42';

        return $id;
    }, 'not_found'],
    'an approval that was refused to an agent' => [function ($acting): string {
        $acting->actor = Actor::agent('agent-3', person());
        try {
            AuditLog::approve('invoice.voided', Subject::of('invoice', 981));
        } catch (AuditRefused) {
        }

        return DB::table('audit_log_entries')->where('act', 'approval')->value('id');
    }, 'not_a_person'],
]);

it('rejects a link to a later entry', function (): void {
    $acting = auditApp();
    $acting->actor = person();
    DB::beginTransaction();
    $later = FancyAuditLog\EntryBuilder::newId();
    $action = AuditLog::audit('invoice.voided', Subject::of('invoice', 981), approval: $later);
    $approval = AuditLog::approve('invoice.voided', Subject::of('invoice', 981));
    foreach (['id' => $later, 'fields' => str_replace($approval, $later, DB::table('audit_log_inbox')->where('id', $approval)->value('fields'))] as $column => $value) {
        DB::table('audit_log_inbox')->whereIn('id', [$approval, $later])->where('id', '!=', $action)->update([$column => $value]);
    }
    // Signed again, as if the package had written it so: what is tested here is the order.
    $row = (array) DB::table('audit_log_inbox')->where('id', $later)->first();
    unset($row['mac']);
    DB::table('audit_log_inbox')->where('id', $later)->update(['mac' => app(FancyAuditLog\HeadKeys::class)->signed($row)['mac']]);
    DB::commit();

    expect(auditBody($later)->act)->toBe('approval')->and(auditBody($action)->approval->reason)->toBe('not_found');
});

it('rejects an approval for another person', function (): void {
    $acting = auditApp();
    $acting->actor = person();
    $id = AuditLog::approve('user.removed', Subject::of('user', 9));

    expect(linked($acting, $id, 'user.removed', Subject::of('user', 10))->reason)->toBe('other_subject');
});

it('accepts an approval written earlier in the same transaction', function (): void {
    $acting = auditApp();
    $acting->actor = person();
    [$approval, $action] = DB::transaction(fn (): array => [
        $id = AuditLog::approve('invoice.voided', Subject::of('invoice', 981)), AuditLog::audit('invoice.voided', Subject::of('invoice', 981), approval: $id),
    ]);

    expect(auditBody($action)->approval)->status->toBe('verified')->id->toBe($approval);
});

it('refuses an approval by anybody but a person, and records the refusal even when the caller rolls back', function (Actor $actor): void {
    $acting = auditApp();
    $acting->actor = $actor;
    expect(fn () => DB::transaction(fn () => AuditLog::approve('invoice.voided', Subject::of('invoice', 981))))->toThrow(AuditRefused::class);
    $row = DB::table('audit_log_entries')->where('chain', 't:42')->first();

    expect($row)->act->toBe('approval')->outcome->toBe('refused')->actor_kind->toBe($actor->kind);
})->with([[Actor::agent('agent-3', Actor::person('user', 7))], [Actor::system('nightly')], [Actor::unknown()]]);
