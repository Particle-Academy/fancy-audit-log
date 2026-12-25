<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\Admin;
use FancyAuditLog\Tests\Support\TestApp;
use FancyAuditLog\Tests\Support\User;
use Illuminate\Support\Facades\DB;

it('seals an entry straight away when no transaction is open', function (): void {
    $acting = auditApp();
    $acting->actor = Actor::person('user', 7, 'Ada Example');
    auditRequest();
    $id = AuditLog::audit('invoice.voided', Subject::of('invoice', 981), ['reason' => 'Duplicate']);
    $body = auditBody($id);

    expect($id)->toMatch('/^[0-9a-f]{32}$/')
        ->and($body->event)->toBe('invoice.voided')->and($body->chain)->toBe('t:42')->and($body->seq)->toBe(1)
        ->and($body->subject)->toEqual((object) ['digest' => null, 'id' => '981', 'type' => 'invoice'])
        ->and($body->at)->toBe('2026-12-24T12:00:00.000000Z')
        ->and(DB::table('audit_log_inbox')->count())->toBe(0)
        ->and(auditProblems())->toBe(['platform' => null, 't:42' => null]);
});

it('keeps no person, address or user agent in the chain', function (): void {
    $acting = auditApp();
    $acting->actor = Actor::person('user', 'user-7001', 'Ada Example');
    auditRequest('203.0.113.77', 'Example/1.0');
    AuditLog::audit('user.updated', Subject::of('user', 'user-7002'), ['email' => 'grace@example.com', 'plan' => 'pro']);
    $entries = json_encode(DB::table('audit_log_entries')->get(), JSON_UNESCAPED_SLASHES);

    expect($entries)->not->toContain('user-7001')->not->toContain('user-7002')->not->toContain('Ada')
        ->not->toContain('203.0.113.77')->not->toContain('Example/1.0')->not->toContain('grace@example.com')
        ->toContain('plan');
    expect(DB::table('audit_log_personal')->orderBy('id')->pluck('person_id', 'slot')->all())
        ->toBe(['actor' => 'user-7001', 'subject' => 'user-7002', 'payload:email' => 'user-7002', 'ip' => 'user-7001', 'userAgent' => 'user-7001']);
});

it('files a payload value under the actor when the subject is not a person', function (): void {
    $acting = auditApp();
    $acting->actor = Actor::agent('agent-3', Actor::person('user', 7));
    auditRequest();
    AuditLog::audit('invoice.sent', Subject::of('invoice', 1), ['email' => 'x@example.com']);

    expect(DB::table('audit_log_personal')->pluck('person_id', 'slot')->all())
        ->toBe(['onBehalfOf' => '7', 'payload:email' => '7', 'ip' => '7', 'userAgent' => '7']);
});

it('takes the actor from the resolver and never from the payload', function (): void {
    $acting = auditApp();
    $acting->actor = Actor::agent('agent-3', Actor::account('acme'));
    $body = auditBody(AuditLog::audit('invoice.voided', payload: ['actor' => ['kind' => 'person', 'id' => '1'], 'seq' => 99, 'hash' => 'x', 'approval' => 'y', '__proto__' => 1]));

    expect($body->actor)->toEqual((object) ['digest' => null, 'id' => 'agent-3', 'kind' => 'agent'])
        ->and($body->onBehalfOf)->toEqual((object) ['digest' => null, 'id' => 'acme', 'kind' => 'account'])
        ->and($body->seq)->toBe(1)->and($body->approval)->toBeNull()
        ->and($body->payload->actor->id)->toBe('1')->and($body->payload->seq)->toBe(99);
});

it('still writes the entry when the resolver fails', function (Closure $break): void {
    $acting = auditApp();
    $break($acting);
    $body = auditBody(AuditLog::audit('invoice.voided'));

    expect($body->actor)->toEqual((object) ['digest' => null, 'id' => null, 'kind' => 'unknown', 'reason' => 'resolver_failed'])
        ->and(TestApp::$reported->all)->toHaveCount(1);
})->with([
    'it throws' => [function ($acting): void { $acting->actorThrows = true; }],
    'its answer cannot be an actor' => [function ($acting): void { $acting->actor = Actor::account('acme'); }],
    'its id does not fit' => [function ($acting): void { $acting->actor = Actor::person('user', str_repeat('9', 192)); }],
]);

it('puts an entry without a usable tenant on the unassigned chain', function (mixed $tenant, bool $throws, int $reports): void {
    $acting = auditApp();
    [$acting->tenant, $acting->tenantThrows] = [$tenant, $throws];

    expect(auditBody(AuditLog::audit('invoice.voided'))->chain)->toBe('unassigned')
        ->and(TestApp::$reported->all)->toHaveCount($reports);
})->with([[null, false, 0], ['', false, 0], ['1', true, 1], [' ', false, 1]]);

it('gives odd tenant ids a chain of their own', function (): void {
    $acting = auditApp();
    foreach (['0', '*', 'platform', 'Acme', 'acme'] as $tenant) {
        $acting->tenant = $tenant;
        AuditLog::audit('invoice.voided');
    }

    expect(array_keys(auditProblems()))->toBe(['platform', 't:*', 't:0', 't:Acme', 't:acme', 't:platform'])
        ->and(array_filter(auditProblems()))->toBe([]);
});

it('gives an app without tenants one chain', function (): void {
    auditApp(['fancy-audit-log.tenancy.enabled' => false]);

    expect(auditBody(AuditLog::audit('invoice.voided'))->chain)->toBe('t:app');
});

it('names the signed-in user by default, and the same person as a subject', function (): void {
    $app = TestApp::boot(['fancy-audit-log.tenancy.enabled' => false]);
    auditRequest();
    $user = User::create(['name' => 'Ada', 'email' => 'ada@example.com', 'password' => 'x']);
    expect(auditBody(AuditLog::audit('before.sign_in'))->actor->kind)->toBe('unknown');
    $app['auth']->guard()->setUser($user);
    AuditLog::audit('profile.updated', $user);
    AuditLog::audit('profile.updated', Subject::of(User::class, 1));
    $admin = new Admin(['name' => 'Root']);
    $admin->id = 1;
    AuditLog::audit('admin.updated', $admin);

    // User 1 and admin 1 are two people.
    expect(DB::table('audit_log_personal')->where('slot', 'actor')->distinct()->pluck('person_type')->all())->toBe(['user'])
        ->and(DB::table('audit_log_personal')->where('slot', 'subject')->orderBy('seq')->pluck('person_type')->all())->toBe(['user', 'user', 'admins']);
});

it('says when there was no request, and when an address is switched off', function (): void {
    auditApp();
    expect(auditBody(AuditLog::audit('job.ran'))->network->ip)->toEqual((object) ['digest' => null, 'state' => 'none']);

    auditApp(['fancy-audit-log.network.ip' => false]);
    auditRequest();
    $body = auditBody(AuditLog::audit('invoice.voided'));
    expect($body->network->ip->state)->toBe('off')->and($body->network->userAgent->state)->toBe('recorded')
        ->and(auditEverything())->not->toContain('203.0.113.7');
});

it('redacts before the first insert', function (): void {
    auditApp();
    DB::beginTransaction();
    AuditLog::audit('invoice.voided', payload: ['apiKey' => 'planted-secret', 'note' => 'whsec_planted']);
    // Still in the inbox: nothing has been sealed.
    expect(DB::table('audit_log_inbox')->count())->toBe(1)
        ->and(auditEverything())->not->toContain('planted')->toContain('[redacted]');
    DB::commit();
    expect(auditEverything())->not->toContain('planted');
});

it('replaces a payload that is too large and still writes the entry', function (): void {
    auditApp();
    $body = auditBody(AuditLog::audit('import.done', payload: ['rows' => range(1, 500)]));

    expect($body->payload)->toBe('[too large: more than 100 keys]');
});

it('has no way to change or delete an entry', function (): void {
    $public = array_map(fn (ReflectionMethod $m) => $m->getName(), new ReflectionClass(FancyAuditLog\Laravel\AuditLogManager::class)->getMethods(ReflectionMethod::IS_PUBLIC));
    sort($public);

    expect($public)->toBe(['__construct', 'acrossTenants', 'approve', 'audit', 'correct', 'erasePerson', 'fact', 'forTenant', 'unassigned']);
    foreach (['audit', 'approve', 'correct'] as $method) {
        $names = array_map(fn (ReflectionParameter $p) => $p->getName(), new ReflectionMethod(FancyAuditLog\Laravel\AuditLogManager::class, $method)->getParameters());
        expect(array_intersect($names, ['actor', 'tenant', 'ip', 'userAgent', 'at']))->toBe([]);
    }
});

it('refuses to boot with a setting it cannot honour', function (array $config): void {
    expect(fn () => TestApp::boot($config))->toThrow(FancyAuditLog\InvalidAuditConfiguration::class);
})->with([[['fancy-audit-log.limits' => ['page' => 0]]], [['fancy-audit-log.on_failure' => ['default' => 'ignore']]],
    [['fancy-audit-log.on_rollback' => ['events' => ['a.*' => 'fail']]]], [['fancy-audit-log.prune.days' => 0]], [['fancy-audit-log.prune.tenants' => ['7' => -1]]],
    [['fancy-audit-log.tenancy' => ['enabled' => false, 'single' => '']]]]);
