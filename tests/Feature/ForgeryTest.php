<?php

declare(strict_types=1);

/*
 * What somebody can do who may write to the database but has no application key.
 */

use FancyAuditLog\Actor;
use FancyAuditLog\Entry;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Console\VerifyCommand;
use FancyAuditLog\PersonalValue;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/** A complete body, as anybody can type one. */
function forgedFields(string $chain, array $fields): array
{
    $none = ['digest' => null, 'state' => 'none'];

    return $fields + [
        'act' => 'action', 'actor' => ['digest' => null, 'id' => 'fancy-audit-log', 'kind' => 'system'], 'approval' => null, 'at' => '2026-12-24T10:15:30.123456Z',
        'chain' => $chain, 'corrects' => null, 'event' => 'x.y', 'id' => bin2hex(random_bytes(16)), 'network' => ['ip' => $none, 'userAgent' => $none], 'onBehalfOf' => null,
        'outcome' => 'succeeded', 'payload' => new stdClass, 'payloadPersonal' => null, 'purpose' => 'fancy-audit-log', 'redacted' => [], 'subject' => null, 'v' => 1,
    ];
}

function forgeWaiting(string $chain, array $fields = [], array $personal = []): string
{
    $fields = forgedFields($chain, $fields);
    DB::table('audit_log_inbox')->insert(['id' => $fields['id'], 'chain' => $chain, 'saved_at' => $fields['at'], 'fields' => json_encode($fields), 'personal' => json_encode($personal)]
        + (Schema::hasColumn('audit_log_inbox', 'mac') ? ['mac' => hash('sha256', 'guess')] : []));

    return $fields['id'];
}

/** The actor fields and values of a person nobody signed in as. */
function forgedPerson(): array
{
    [$salt, $value] = [str_repeat('ab', 32), '{"id":"1","name":"The CFO","type":"user"}'];

    return [['digest' => PersonalValue::digest('actor', $value, $salt), 'id' => null, 'kind' => 'person'],
        ['slot' => 'actor', 'value' => $value, 'salt' => $salt, 'personType' => 'user', 'personId' => '1']];
}

/** Leaves one real entry waiting, as a crash between the commit and the sealing does. */
function leaveWaiting(Closure $audit): array
{
    DB::beginTransaction();
    $audit();
    $row = (array) DB::table('audit_log_inbox')->orderByDesc('position')->first();
    DB::rollBack();
    DB::table('audit_log_inbox')->insert($row);

    return $row;
}

it('does not believe an approval that was put in the inbox', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    [$actor, $value] = forgedPerson();
    $forged = forgeWaiting('t:42', ['act' => 'approval', 'event' => 'payment.sent', 'actor' => $actor], [$value]);
    $id = AuditLog::audit('payment.sent', approval: $forged);

    expect(auditBody($id)->approval)->status->toBe('rejected')->reason->toBe('not_found')
        ->and(auditEvents())->toBe(['n.1', 'payment.sent'])
        ->and(auditProblems()['t:42'])->toBe('waiting_refused');
});

it('does not believe an approval that was put among the entries', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    [$actor, $value] = forgedPerson();
    $last = DB::table('audit_log_chains')->where('chain', 't:42')->first();
    // Far ahead, where no real number collides with it yet; and, worse, one that fits exactly.
    foreach ([90 => str_repeat('0', 64), (int) $last->last_seq => null] as $seq => $previous) {
        $fields = forgedFields('t:42', ['act' => 'approval', 'event' => 'payment.sent', 'actor' => $actor, 'sealedAt' => '2026-12-24T10:15:30.123456Z', 'seq' => $seq]);
        ksort($fields);
        $body = json_encode($fields);
        $old = DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', $seq);
        $previous ??= $old->value('prev_hash');
        $old->delete();
        DB::table('audit_log_entries')->insert(['seq' => $seq] + Entry::columns(json_decode($body)) + ['body' => $body, 'prev_hash' => $previous, 'hash' => Entry::hash($previous, $body)]
            + (Schema::hasColumn('audit_log_entries', 'mac') ? ['mac' => hash('sha256', 'guess')] : []));
        $id = AuditLog::audit('payment.sent', approval: $fields['id']);
        expect(auditBody($id)->approval)->status->toBe('rejected')->reason->toBe('not_verifiable');
    }
});

it('does not believe an approval that was edited after it was sealed', function (): void {
    $acting = auditApp();
    $acting->actor = Actor::person('user', 7);
    $approval = AuditLog::approve('payment.sent', Subject::of('payment', 1));
    $row = DB::table('audit_log_entries')->where('id', $approval)->first();
    $body = str_replace('"id":"1","type":"payment"', '"id":"2","type":"payment"', $row->body);
    DB::table('audit_log_entries')->where('id', $approval)->update(['body' => $body, 'hash' => Entry::hash($row->prev_hash, $body), 'subject_id' => '2']);

    expect(auditBody(AuditLog::audit('payment.sent', Subject::of('payment', 2), approval: $approval))->approval->status)->toBe('rejected');
});

it('survives an approval whose text cannot be read', function (): void {
    $acting = auditApp();
    $acting->actor = Actor::person('user', 7);
    $approval = AuditLog::approve('payment.sent');
    DB::table('audit_log_entries')->where('id', $approval)->update(['body' => 'nonsense']);

    expect(auditBody(AuditLog::audit('payment.sent', approval: $approval))->approval->status)->toBe('rejected');
});

it('seals no erasure and no pruning that came through the inbox', function (string $event, array $payload): void {
    auditApp();
    auditRequest();
    foreach (range(1, 5) as $n) {
        AuditLog::audit("n.{$n}");
    }
    $payload = str_contains($event, 'pruned') ? ['lastHash' => DB::table('audit_log_entries')->where('chain', 't:42')->where('seq', 4)->value('hash')] + $payload : $payload;
    forgeWaiting('t:42', ['act' => 'maintenance', 'event' => $event, 'payload' => $payload]);
    AuditLog::audit('n.6');
    auditCommand(VerifyCommand::class);

    expect(auditEvents())->toBe(['n.1', 'n.2', 'n.3', 'n.4', 'n.5', 'n.6']);
})->with([
    ['audit_log.personal_erased', ['request' => null, 'seqs' => ['ip' => '1-5'], 'values' => 5]],
    ['audit_log.pruned', ['count' => 4, 'policy' => ['before' => 'x', 'days' => 30], 'upTo' => 4]],
]);

it('refuses a waiting entry in which anything was changed', function (string $column, Closure $change): void {
    auditApp()->actor = Actor::person('user', 7, 'Ada');
    AuditLog::audit('n.0');
    $row = leaveWaiting(fn () => AuditLog::audit('payment.sent', payload: ['amount' => 100]));
    DB::table('audit_log_inbox')->update([$column => $change($row[$column])]);
    AuditLog::audit('n.1');
    if ($column === 'chain') {
        auditCommand(VerifyCommand::class);
    }

    expect(DB::table('audit_log_entries')->where('event', 'payment.sent')->count())->toBe(0)
        ->and(auditEvents())->toBe(['n.0', 'n.1'])
        ->and(DB::table('audit_log_inbox')->count())->toBe(1)
        ->and(auditCommand(VerifyCommand::class)[0])->toBe(1);
})->with([
    'its fields' => ['fields', fn (string $v): string => str_replace('100', '1', $v)],
    'its personal values' => ['personal', fn (string $v): string => str_replace('Ada', 'Eve', $v)],
    'its chain' => ['chain', fn (): string => 't:43'],
    'its id' => ['id', fn (): string => str_repeat('a', 32)],
    'its time' => ['saved_at', fn (): string => '2020-01-01T00:00:00.000000Z'],
]);

it('still seals a real entry that waited', function (): void {
    auditApp()->actor = Actor::person('user', 7, 'Ada');
    leaveWaiting(fn () => AuditLog::audit('payment.sent', payload: ['amount' => 100]));
    AuditLog::audit('n.1');

    expect(auditEvents())->toBe(['payment.sent', 'n.1'])->and(array_filter(auditProblems()))->toBe([]);
});

it('does not let an entry be sealed twice', function (): void {
    auditApp();
    $row = leaveWaiting(fn () => AuditLog::audit('payment.sent'));
    AuditLog::audit('n.1');
    DB::table('audit_log_inbox')->insert($row);
    AuditLog::audit('n.2');

    // The copy may not stop the chain either.
    expect(auditEvents())->toBe(['payment.sent', 'n.1', 'n.2'])->and(auditProblems()['t:42'])->toBe('waiting_refused');
});

it('covers the pruning point with the check on the end of the chain', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    DB::table('audit_log_chains')->where('chain', 't:42')->update(['pruned_seq' => 1]);
    AuditLog::audit('n.2');

    expect(auditEvents())->toBe(['n.1'])->and(TestApp::$reported->all[0])->toBeInstanceOf(FancyAuditLog\ChainDamaged::class);
});

it('opens no chain for a forged entry', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    forgeWaiting('t:nobody');
    [$code] = auditCommand(VerifyCommand::class);

    expect($code)->toBe(1)->and(DB::table('audit_log_chains')->where('chain', 't:nobody')->exists())->toBeFalse()
        ->and(auditProblems()['t:nobody'])->toBe('waiting_refused');
});

it('reports rows of a chain that does not exist', function (string $table): void {
    auditApp();
    auditRequest();
    AuditLog::audit('n.1');
    $row = (array) DB::table($table)->where('chain', 't:42')->first();
    unset($row['id']);
    DB::table($table)->insert([...$row, 'chain' => 't:nobody'] + ($table === 'audit_log_entries' ? ['id' => str_repeat('c', 32)] : []));

    expect(auditProblems())->toBe(['platform' => null, 't:42' => null, 't:nobody' => 'chain_missing']);
})->with(['audit_log_entries', 'audit_log_personal']);

it('does not believe who an approval was about once that was changed beside it', function (): void {
    auditApp()->actor = Actor::person('user', 7);
    $approval = AuditLog::approve('user.removed', Subject::of('user', 9));
    DB::table('audit_log_personal')->where('entry_id', $approval)->where('slot', 'subject')->update(['person_id' => '10', 'value' => '{"id":"10","type":"user"}']);

    expect(auditBody(AuditLog::audit('user.removed', Subject::of('user', 10), approval: $approval))->approval)->status->toBe('rejected')->reason->toBe('other_subject');
});

it('takes none of the log\'s own entries from the inbox, however well signed', function (): void {
    auditApp();
    AuditLog::audit('n.1');
    $id = forgeWaiting('t:42', ['act' => 'maintenance', 'event' => 'audit_log.pruned']);
    if (Schema::hasColumn('audit_log_inbox', 'mac')) {
        $row = (array) DB::table('audit_log_inbox')->where('id', $id)->first();
        unset($row['mac']);
        DB::table('audit_log_inbox')->update(['mac' => app(FancyAuditLog\HeadKeys::class)->signed($row)['mac']]);
    }
    AuditLog::audit('n.2');

    expect(auditEvents())->toBe(['n.1', 'n.2'])->and(DB::table('audit_log_inbox')->value('refused'))->toBe('maintenance');
});
