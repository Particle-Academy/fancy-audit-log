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

it('refuses a correction that would lose the owner a value had', function (array $named, array $new, string $path): void {
    auditApp()->actor = Actor::person('user', '7');
    $bob = Subject::of('user', '8');
    $id = AuditLog::audit('invite.sent', null, $named, whose: [$path => $bob]);
    $refused = null;
    try {
        AuditLog::correct($id, $new);
    } catch (AuditRefused $e) {
        $refused = $e;
    }

    expect($refused)->toBeInstanceOf(AuditRefused::class)
        ->and($refused->getMessage())->toContain("[{$path}]")->toContain('whose')->not->toContain('new@example.com')->not->toContain('user 8')
        ->and(auditEvents())->toHaveCount(1);
})->with([
    'the value itself' => [['email' => 'old@example.com'], ['email' => 'new@example.com'], 'email'],
    'inside others' => [['guest' => ['mail' => 'old@example.com', 'n' => 1]], ['guest' => ['mail' => 'new@example.com']], 'guest.mail'],
    'a part of it' => [['guest' => ['mail' => 'old@example.com']], ['guest' => ['mail' => 'new@example.com']], 'guest'],
    'what it was a part of' => [['guest' => ['mail' => 'old@example.com']], ['guest' => 'new@example.com'], 'guest.mail'],
]);

it('takes such a correction with an owner, without a value there, or about something else', function (): void {
    auditApp()->actor = Actor::person('user', '7');
    $bob = Subject::of('user', '8');
    $id = AuditLog::audit('invite.sent', null, ['guest' => ['mail' => 'old@example.com', 'n' => 1]], whose: ['guest.mail' => $bob]);
    AuditLog::correct($id, ['guest' => ['mail' => 'new@example.com']], whose: ['guest.mail' => $bob]);
    AuditLog::correct($id, ['guest' => ['mail' => 'newer@example.com', 'n' => 2]], whose: ['guest' => $bob]);
    AuditLog::correct($id, ['guest' => ['mail' => null, 'n' => 3]], whose: ['guest.n' => $bob]);
    AuditLog::correct($id, ['plan' => 'pro']);
    AuditLog::erasePerson('user', '8');

    expect(auditEvents())->toHaveCount(6)->and(auditEverything())->not->toContain('@example.com')->and(array_filter(auditProblems()))->toBe([]);
});

it('remembers the owner from a correction, and from an entry not sealed yet', function (): void {
    auditApp()->actor = Actor::person('user', '7');
    $bob = Subject::of('user', '8');
    $id = AuditLog::audit('invite.sent');
    AuditLog::correct($id, ['email' => 'old@example.com'], whose: ['email' => $bob]);
    expect(fn () => AuditLog::correct($id, ['email' => 'new@example.com']))->toThrow(AuditRefused::class, '[email]');
    DB::transaction(function () use ($bob): void {
        $id = AuditLog::audit('invite.sent', null, ['email' => 'old@example.com'], whose: ['email' => $bob]);
        expect(fn () => AuditLog::correct($id, ['email' => 'new@example.com']))->toThrow(AuditRefused::class, '[email]');
    });
});

it('says how to write a key that contains a dot', function (): void {
    auditApp()->actor = Actor::person('user', '7');
    $bob = Subject::of('user', '8');
    expect(fn () => AuditLog::audit('n.1', null, ['guest.note' => 'v'], whose: ['guest.note' => $bob]))->toThrow(AuditRefused::class, "'guest\.note'");
    AuditLog::audit('n.1', null, ['guest.note' => 'about Bob'], whose: ['guest\.note' => $bob]);
    AuditLog::erasePerson('user', '8');
    expect(auditEverything())->not->toContain('about Bob');
});

it('refuses an owner that is not one', function (mixed $owner): void {
    auditApp()->actor = Actor::person('user', '7');
    try {
        AuditLog::audit('n.1', null, ['email' => 'bob@example.com'], whose: ['email' => $owner]);
        $this->fail('nothing was thrown');
    } catch (FancyAuditLog\AuditException $e) {
        expect($e)->toBeInstanceOf(AuditRefused::class)->and($e->getMessage())->toContain('Subject::of')->not->toContain('planted');
    }
})->with(['user:planted', 8, null, [['planted']]]);
