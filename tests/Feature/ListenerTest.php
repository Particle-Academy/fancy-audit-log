<?php

declare(strict_types=1);

use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Listeners\PasskeyListener;
use FancyAuditLog\Tests\Support\TestApp;
use FancyAuditLog\Tests\Support\User;
use FancyPasskeys\Laravel\Events\PasskeyAuthenticated;
use FancyPasskeys\Laravel\Events\PasskeyCloneDetected;
use FancyPasskeys\Laravel\Events\PasskeyRegistered;
use FancyPasskeys\StoredCredential;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

function listeningApp(array $config = []): User
{
    // The default resolver and no tenant yet, as at a real sign-in.
    TestApp::boot(['fancy-audit-log.listeners' => ['auth' => true, 'passkeys' => true], ...$config]);
    auditRequest();

    return User::create(['name' => 'Ada', 'email' => 'ada@example.com', 'password' => app('hash')->make('planted-password')]);
}

/** @return stdClass the only entry of an event, with who it is filed under per slot in `people` */
function onlyEntry(string $event): stdClass
{
    $rows = DB::table('audit_log_entries')->where('event', $event)->get();
    expect($rows)->toHaveCount(1);
    $body = json_decode($rows[0]->body);
    $body->people = DB::table('audit_log_personal')->where('entry_id', $rows[0]->id)->pluck('person_id', 'slot')->all();

    return $body;
}

it('records a sign-in and a sign-out by the person themselves', function (): void {
    $user = listeningApp();
    $guard = app('auth')->guard();
    expect($guard->attempt(['email' => 'ada@example.com', 'password' => 'planted-password']))->toBeTrue();
    $guard->logout();

    foreach (['auth.signed_in', 'auth.signed_out'] as $event) {
        $entry = onlyEntry($event);
        expect($entry)->chain->toBe('unassigned')->outcome->toBe('succeeded')
            ->and($entry->actor->kind)->toBe('person')->and($entry->people)->actor->toBe((string) $user->id)->subject->toBe((string) $user->id)
            ->and($entry->payload->guard)->toBe('web');
    }
    expect(auditEverything())->not->toContain('planted')->and(array_filter(auditProblems()))->toBe([]);
});

it('never names the account that was attacked as the one who acted', function (): void {
    $user = listeningApp();
    expect(app('auth')->guard()->attempt(['email' => 'ada@example.com', 'password' => 'planted-wrong']))->toBeFalse();
    $entry = onlyEntry('auth.sign_in_failed');

    expect($entry->actor->kind)->toBe('unknown')->and($entry->outcome)->toBe('refused')
        ->and($entry->subject->type)->toBe('user')->and($entry->people['subject'])->toBe((string) $user->id)
        ->and($entry->people)->not->toHaveKey('actor')
        // What was typed is in the event, and stays there.
        ->and(auditEverything())->not->toContain('planted')->not->toContain('ada@example.com');
});

it('records a failed attempt on no account at all', function (): void {
    listeningApp();
    event(new Failed('web', null, ['email' => 'planted@example.com', 'password' => 'planted']));

    expect(onlyEntry('auth.sign_in_failed')->subject)->toBeNull()->and(auditEverything())->not->toContain('planted');
});

it('records the other sign-in events', function (): void {
    $user = listeningApp();
    event(new Lockout(Request::create('/login', 'POST', ['email' => 'planted@example.com'])));
    event(new PasswordReset($user));
    event(new Logout('web', null));

    expect(onlyEntry('auth.locked_out'))->outcome->toBe('refused')->subject->toBeNull()
        ->and(onlyEntry('auth.password_reset')->people['actor'])->toBe((string) $user->id)
        ->and(onlyEntry('auth.signed_out')->actor->kind)->toBe('unknown')
        ->and(auditEverything())->not->toContain('planted');
});

it('never stops a sign-in, whatever on_failure says', function (): void {
    listeningApp(['fancy-audit-log.on_failure' => ['default' => 'fail']]);
    Schema::drop('audit_log_inbox');

    expect(app('auth')->guard()->attempt(['email' => 'ada@example.com', 'password' => 'planted-password']))->toBeTrue()
        ->and(TestApp::$reported->all)->not->toBe([]);
});

it('keeps a failed attempt when the app rolls back round it', function (): void {
    listeningApp();
    DB::beginTransaction();
    app('auth')->guard()->attempt(['email' => 'ada@example.com', 'password' => 'planted-wrong']);
    DB::rollBack();

    expect(onlyEntry('auth.sign_in_failed')->outcome)->toBe('refused');
});

it('records passkeys by their credential id, which leaves with the person', function (): void {
    $user = listeningApp();
    $credential = new StoredCredential('credential-1', 'planted-key');
    event(new PasskeyRegistered($user, $credential));
    event(new PasskeyAuthenticated($user, $credential));
    event(new PasskeyCloneDetected('credential-1', '2026-12-24T12:00:00Z'));

    expect(onlyEntry('passkey.registered')->people)->actor->toBe((string) $user->id)
        ->and(onlyEntry('passkey.used')->people)->toHaveKey('payload:passkeyId')
        ->and(onlyEntry('passkey.clone_detected'))->outcome->toBe('refused')
        ->and(auditEverything())->toContain('credential-1')->not->toContain('planted-key')
        ->and(json_encode(DB::table('audit_log_entries')->get()))->not->toContain('credential-1')
        // Its event carries a token, so it is left out on purpose.
        ->and(implode(' ', array_keys(PasskeyListener::EVENTS)))->not->toContain('Certificate');

    AuditLog::erasePerson('user', (string) $user->id);
    expect(DB::table('audit_log_personal')->where('value', 'like', '%credential-1%')->count())->toBe(1);
});

it('listens to nothing unless switched on', function (): void {
    $user = listeningApp(['fancy-audit-log.listeners' => []]);
    app('auth')->guard()->login($user);

    expect(DB::table('audit_log_entries')->count())->toBe(0);
});
