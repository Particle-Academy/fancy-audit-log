<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\InvalidAuditConfiguration;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\AuditLogServiceProvider;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Container\Container;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\ServiceProvider;

/** What Octane does for a request: the booted app is cloned, and the clone is the current one. */
function octaneRequest(Application $base): Application
{
    $sandbox = clone $base;
    Container::setInstance($sandbox);
    Facade::clearResolvedInstances();
    Facade::setFacadeApplication($sandbox);
    $sandbox->instance('app', $sandbox);
    $sandbox->instance(Container::class, $sandbox);

    return $sandbox;
}

it('works in a cloned container', function (bool $warm): void {
    $acting = auditApp(['fancy-audit-log.on_rollback' => ['events' => ['attempt.*' => 'keep']], 'fancy-audit-log.on_failure' => ['events' => ['attempt.*' => 'report']],
        'fancy-audit-log.listeners' => ['auth' => true]]);
    $base = app();
    $base['db'];
    if ($warm) {
        AuditLog::audit('warm.up');
    }
    foreach (['42', '43'] as $tenant) {
        $sandbox = octaneRequest($base);
        // Each request has its own idea of who and where.
        $mine = clone $acting;
        $mine->tenant = $tenant;
        $mine->actor = Actor::system("worker-{$tenant}");
        $sandbox->instance(FancyAuditLog\ActorResolver::class, $mine);
        $sandbox->instance(FancyAuditLog\TenantResolver::class, $mine->tenants());
        auditRequest("203.0.113.{$tenant}");
        DB::beginTransaction();
        $id = AuditLog::audit('attempt.transfer');
        event(new Illuminate\Auth\Events\Failed('web', null, []));
        DB::rollBack();
        // Already now: ending the request would write what the end of the transaction should have written.
        expect(auditRow($id))->not->toBeNull();
        $sandbox->terminate();
        $body = auditBody($id);

        expect($body->chain)->toBe("t:{$tenant}")->and($body->actor->id)->toBe("worker-{$tenant}")
            ->and(DB::table('audit_log_personal')->where('entry_id', $id)->where('slot', 'ip')->value('value'))->toBe("\"203.0.113.{$tenant}\"")
            ->and(auditEvents("t:{$tenant}"))->toContain('auth.sign_in_failed');
    }
    expect(array_filter(auditProblems()))->toBe([]);
})->with(['nothing resolved before' => [false], 'resolved before' => [true]]);

it('cleans, cuts and redacts the reason for an unknown actor', function (): void {
    $acting = auditApp();
    $acting->actor = Actor::unknown("a\xFFb");
    expect(auditBody(AuditLog::audit('a.b'))->actor->reason)->toBe("a\u{FFFD}b");
    $acting->actor = Actor::unknown('token whsec_planted expired');
    expect(auditBody(AuditLog::audit('a.b'))->actor->reason)->toBe('[redacted]');
    $acting->actor = Actor::agent('a', Actor::unknown(str_repeat('é', 100_000)));
    expect(auditBody(AuditLog::audit('a.b'))->onBehalfOf->reason)->toBe(str_repeat('é', 191));
});

it('cleans, cuts and redacts an erasure\'s request id', function (string $given, string $kept): void {
    auditApp()->actor = Actor::person('user', 1);
    AuditLog::audit('a.b');
    AuditLog::erasePerson('user', 1, $given);

    expect(json_decode(DB::table('audit_log_entries')->where('event', 'audit_log.personal_erased')->value('body'))->payload->request)->toBe($kept);
})->with([['request-1', 'request-1'], ["a\xFFb", "a\u{FFFD}b"], ['whsec_planted', '[redacted]'], [str_repeat('y', 100_000), str_repeat('y', 191)]]);

it('replaces a secret in a user agent', function (): void {
    auditApp();
    auditRequest(userAgent: 'curl Bearer planted-token');
    AuditLog::audit('a.b');

    expect(DB::table('audit_log_personal')->where('slot', 'userAgent')->value('value'))->toBe('"[redacted]"');
});

it('gives no weight to an approval that was only attempted, or whose subject is gone', function (): void {
    $acting = auditApp(['fancy-audit-log.on_rollback' => ['events' => ['a.kept' => 'keep']], 'fancy-audit-log.on_failure' => ['events' => ['a.kept' => 'report']]]);
    $acting->actor = Actor::person('user', 7);
    DB::beginTransaction();
    $attempted = AuditLog::approve('a.kept');
    DB::rollBack();
    expect(auditBody(AuditLog::audit('a.kept', approval: $attempted))->approval)->status->toBe('rejected')->reason->toBe('not_given');

    $approval = AuditLog::approve('user.removed', Subject::of('user', 9));
    AuditLog::erasePerson('user', 9);
    TestApp::$clock->move('+1 hour');
    expect(auditBody(AuditLog::audit('user.removed', Subject::of('user', 9), approval: $approval))->approval)->status->toBe('rejected')->reason->toBe('other_subject');
});

it('accepts a long type, up to a limit of the app\'s own', function (): void {
    $type = 'App\Modules\Billing\Infrastructure\Persistence\Models\SubscriptionInvoice';
    auditApp();
    expect(auditBody(AuditLog::audit('a.b', Subject::of($type, 1)))->subject->type)->toBe($type);
    auditApp(['fancy-audit-log.limits' => ['subject_type' => 20]]);
    expect(fn () => AuditLog::audit('a.b', Subject::of($type, 1)))->toThrow(FancyAuditLog\AuditRefused::class, '1 to 20');
});

it('refuses an application key that is not one', function (string $key, array $previous): void {
    auditApp(['app.key' => $key, 'app.previous_keys' => $previous]);

    expect(fn () => AuditLog::audit('a.b'))->toThrow(InvalidAuditConfiguration::class);
})->with([
    'a previous key with nothing in it' => ['base64:'.base64_encode(TestApp::KEY), ['base64:']],
    'a previous key that is not base64' => ['base64:'.base64_encode(TestApp::KEY), ['base64:@@@@']],
    'a short previous key' => ['base64:'.base64_encode(TestApp::KEY), ['short']],
    'a current key that is not base64' => ['base64:@@@@', []],
]);

it('seals what waited under the previous application key', function (bool $listed): void {
    auditApp();
    AuditLog::audit('n.1');
    $row = leaveWaiting(fn () => AuditLog::audit('n.2'));
    auditKeys(str_repeat('n', 32), $listed ? [TestApp::KEY] : []);
    AuditLog::audit('n.3');

    expect(auditEvents())->toBe($listed ? ['n.1', 'n.2', 'n.3'] : ['n.1']);
})->with([true, false]);

it('keeps the cause of a failure out of every argument', function (): void {
    auditApp();
    auditRequest('203.0.113.77');
    Schema::drop('audit_log_inbox');
    try {
        AuditLog::audit('a.b');
        $this->fail('nothing was thrown');
    } catch (FancyAuditLog\AuditWriteFailed $e) {
        expect(everythingIn($e))->not->toContain('203.0.113.77')
            ->and($e->reason)->toContain('QueryException');
    }
});

it('does not offer a second copy of migrations that already run', function (): void {
    auditApp();

    expect(ServiceProvider::pathsToPublish(AuditLogServiceProvider::class, 'fancy-audit-log-migrations'))->toBe([])
        ->and(ServiceProvider::pathsToPublish(AuditLogServiceProvider::class, 'fancy-audit-log-config'))->toHaveCount(1);
});

it('never stops a sign-in, even when the log itself cannot be made', function (): void {
    auditApp(['app.previous_keys' => ['base64:'], 'fancy-audit-log.listeners' => ['auth' => true]]);
    event(new Illuminate\Auth\Events\Failed('web', null, []));

    expect(TestApp::$reported->all)->toHaveCount(1);
});

it('puts a row back that an older process refused, once its check is good, and never otherwise', function (bool $changed): void {
    auditApp();
    [$old, $new] = [TestApp::KEY, str_repeat('n', 32)];
    AuditLog::audit('n.1');
    auditKeys($new, [$old]);
    leaveWaiting(fn () => AuditLog::audit('n.2'));
    // A worker that was not restarted knows only the old key.
    auditKeys($old, []);
    AuditLog::audit('n.3');
    expect(auditEvents())->toBe(['n.1', 'n.3']);
    if ($changed) {
        DB::table('audit_log_inbox')->update(['saved_at' => '2020-01-01T00:00:00.000000Z']);
    }
    auditKeys($new, [$old]);
    $row = (string) DB::table('audit_log_inbox')->value('position');
    [$code, $text] = auditCommand(FancyAuditLog\Laravel\Console\ResolveCommand::class, ['row' => $row]);

    expect($code)->toBe(0)->and(auditEvents())->toBe($changed ? ['n.1', 'n.3'] : ['n.1', 'n.3', 'n.2'])
        ->and(str_contains($text, 'put back and sealed'))->toBe(! $changed)
        ->and(array_filter(auditProblems()))->toBe([]);
})->with(['good' => [false], 'changed' => [true]]);

it('records no address when the proxy headers contradict each other', function (): void {
    auditApp();
    $request = Request::create('/invoices', 'POST', server: ['REMOTE_ADDR' => '203.0.113.7', 'HTTP_USER_AGENT' => 'Example/1.0',
        'HTTP_FORWARDED' => 'for=198.51.100.1', 'HTTP_X_FORWARDED_FOR' => '198.51.100.2']);
    $request->setRouteResolver(static fn (): Route => new Route('POST', '/invoices', static fn () => null));
    app()->instance('request', $request);
    Request::setTrustedProxies(['203.0.113.7'], Request::HEADER_FORWARDED | Request::HEADER_X_FORWARDED_FOR);
    try {
        AuditLog::audit('n.1');
        AuditLog::audit('n.2');
    } finally {
        Request::setTrustedProxies([], -1);
    }

    expect(auditEvents())->toBe(['n.1', 'n.2'])
        ->and(DB::table('audit_log_personal')->pluck('slot')->unique()->values()->all())->toBe(['userAgent'])
        ->and(TestApp::$reported->all)->toBe([]);
});

it('never takes two redacted subjects for one', function (string $type): void {
    $acting = auditApp();
    $acting->actor = Actor::person('user', 7);
    $approval = AuditLog::approve('key.revoked', Subject::of($type, 'whsec_planted_one'));

    expect(auditBody(AuditLog::audit('key.revoked', Subject::of($type, 'whsec_planted_two'), approval: $approval))->approval)
        ->status->toBe('rejected')->reason->toBe('other_subject');
})->with(['key', 'user']);

it('cannot do without an old key while anything sealed under it is left', function (): void {
    $acting = auditApp();
    [$old, $new] = [TestApp::KEY, str_repeat('n', 32)];
    AuditLog::audit('n.1');
    auditKeys($new, [$old]);
    AuditLog::audit('n.2');
    auditKeys($new, []);

    // The platform chain got nothing new, so its end is still sealed under the old key, and no new tenant can begin.
    expect(auditProblems())->toBe(['platform' => 'head_mismatch', 't:42' => 'not_verifiable']);
    $acting->tenant = 'new';
    AuditLog::audit('n.3');
    expect(auditEvents('t:new'))->toBe([])->and(DB::table('audit_log_inbox')->count())->toBe(1);
    auditKeys($new, [$old]);
    app(FancyAuditLog\Sealer::class)->sealAll('t:new');
    expect(auditEvents('t:new'))->toBe(['n.3'])->and(array_filter(auditProblems()))->toBe([]);
    // Now its end is under the new key, and its first entry never will be.
    auditKeys($new, []);
    expect(auditProblems())->toBe(['platform' => 'not_verifiable', 't:42' => 'not_verifiable', 't:new' => null]);
});
