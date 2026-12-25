<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\AuditRefused;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Compliance\AuditLogRegistrant;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\TestApp;
use FancyAuditLog\Tests\Support\User;
use FancyCompliance\DataRights\ExportWriter;
use FancyCompliance\DataRights\SubjectKeys;
use Illuminate\Support\Facades\DB;

/** What one person's export holds. */
function exportOf(string $id): array
{
    $writer = new ExportWriter();
    new AuditLogRegistrant()->export(SubjectKeys::of(['user' => $id]), $writer);

    return array_merge(...array_values($writer->sections));
}

function shown(array $entries): string
{
    return json_encode($entries, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
}

it('leaves a value nobody named an owner for out of the actor\'s export, and says so', function (): void {
    auditApp()->actor = Actor::person('user', '7');
    AuditLog::audit('invite.sent', Subject::of('invoice', 1), ['email' => 'bob@example.com', 'plan' => 'pro']);
    $entry = exportOf('7')[0];

    expect(shown([$entry]))->not->toContain('bob@example.com')->toContain('"plan":"pro"')
        ->and($entry['leftOut'])->toBe([['path' => 'email', 'reason' => 'Nobody said whose this value is when it was recorded, so it may be about somebody else.']]);
    // For an erasure it stays with the actor: a value too many gone is better than one kept.
    AuditLog::erasePerson('user', '7');
    expect(auditEverything())->not->toContain('bob@example.com')->and(array_filter(auditProblems()))->toBe([]);
});

it('files a value with the person who is the subject', function (): void {
    auditApp()->actor = Actor::person('user', '7');
    AuditLog::audit('user.updated', Subject::of('user', '8'), ['email' => 'bob@example.com']);

    expect(shown(exportOf('8')))->toContain('bob@example.com')->and(exportOf('8')[0]['leftOut'])->toBe([])
        ->and(shown(exportOf('7')))->not->toContain('bob@example.com');
});

it('files a value with the person the app names', function (): void {
    auditApp()->actor = Actor::person('user', '7');
    AuditLog::audit('invite.sent', Subject::of('invoice', 1), ['email' => 'ada@example.com', 'guest' => ['name' => 'Bob', 'note' => 'left at the door']],
        whose: ['guest.note' => Subject::of('user', '8'), 'guest.name' => new User()->forceFill(['id' => 8])]);
    [$ada, $bob] = [shown(exportOf('7')), shown(exportOf('8'))];

    expect($bob)->toContain('left at the door')->toContain('Bob')->not->toContain('ada@example.com')
        ->and($ada)->not->toContain('left at the door')->not->toContain('Bob')
        // The body holds no sign of who it is about.
        ->and(DB::table('audit_log_entries')->where('chain', 't:42')->value('body'))->not->toContain('left at')
        ->and(AuditLog::erasePerson('user', '8')->values)->toBe(2)
        ->and(auditEverything())->not->toContain('left at the door')->toContain('ada@example.com')
        ->and(array_filter(auditProblems()))->toBe([]);
    AuditLog::erasePerson('user', '7');
    expect(array_filter(auditProblems()))->toBe([]);
});

it('takes the owner in an approval and a correction as well', function (): void {
    $acting = auditApp();
    $acting->actor = Actor::person('user', '7');
    $id = AuditLog::audit('invite.sent');
    AuditLog::correct($id, ['email' => 'bob@example.com'], whose: ['email' => Subject::of('user', '8')]);
    AuditLog::approve('invite.sent', payload: ['email' => 'bob@example.org'], whose: ['email' => Subject::of('user', '8')]);

    expect(shown(exportOf('8')))->toContain('bob@example.com')->toContain('bob@example.org')
        ->and(AuditLog::erasePerson('user', '8')->values)->toBe(2)->and(array_filter(auditProblems()))->toBe([]);
});

it('refuses an owner for a value that is not there, and one who is not a person', function (array $whose): void {
    auditApp()->actor = Actor::person('user', '7');

    expect(fn () => AuditLog::audit('invite.sent', null, ['guest' => ['email' => 'planted@example.com']], whose: $whose))->toThrow(AuditRefused::class)
        ->and(DB::table('audit_log_inbox')->count())->toBe(0)->and(TestApp::$reported->all)->toBe([]);
})->with([
    'a path that is not there' => [['guest.mail' => Subject::of('user', '8')]],
    'not a person' => [['guest.email' => Subject::of('invoice', '8')]],
]);
