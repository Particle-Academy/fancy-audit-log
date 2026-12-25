<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\ActorResolver;
use FancyAuditLog\AuditRefused;
use FancyAuditLog\InvalidAuditConfiguration;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\GuardActorResolver;
use FancyAuditLog\Subject;
use FancyAuditLog\Tests\Support\Acting;
use FancyAuditLog\Tests\Support\Admin;
use FancyAuditLog\Tests\Support\SubUser;
use FancyAuditLog\Tests\Support\TestApp;
use FancyAuditLog\Tests\Support\User;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\GenericUser;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

const TOKEN_GUARD = ['auth.guards.sanctum' => ['driver' => 'token-like', 'provider' => null]];

/** User 1 and admin 1, both signed in, with the default resolver. */
function twoGuards(array $config = TOKEN_GUARD): Acting
{
    $acting = auditApp($config);
    auditRequest();
    app()->bind(ActorResolver::class, GuardActorResolver::class);
    Auth::viaRequest('token-like', fn () => userOne());
    Auth::guard('web')->setUser(userOne());
    Auth::guard('admin')->setUser(new Admin()->forceFill(['id' => 1, 'name' => 'Root']));

    return $acting;
}

function userOne(string $class = User::class): User
{
    return new $class()->forceFill(['id' => 1, 'name' => 'Ada']);
}

/** Runs something behind Laravel's own auth middleware, which moves the default guard. */
function behind(string $guard, Closure $do): mixed
{
    $result = null;
    new Authenticate(app('auth'))->handle(app('request'), function () use ($do, &$result) { $result = $do(); }, $guard);

    return $result;
}

function actorTypeOf(string $id): ?string
{
    return DB::table('audit_log_personal')->where('entry_id', $id)->where('slot', 'actor')->value('person_type');
}

it('gives one person one type, whichever guard let them in', function (): void {
    $acting = twoGuards();
    $user = behind('sanctum', fn () => AuditLog::audit('a.b', userOne()));
    $admin = behind('admin', fn () => AuditLog::audit('a.b', userOne()));
    $web = behind('web', fn () => AuditLog::audit('a.b'));

    expect([actorTypeOf($web), actorTypeOf($user), actorTypeOf($admin)])->toBe(['user', 'user', 'admins'])
        // The id of a person never goes into the hashed text.
        ->and(auditBody($user)->subject)->type->toBe('user')->id->toBeNull()
        ->and(auditBody($admin)->subject)->type->toBe('user')->id->toBeNull();

    $acting->readable = ['42'];
    behind('admin', fn () => AuditLog::forTenant('42'));
    expect([$acting->asked->type, $acting->asked->id])->toBe(['admins', '1']);

    behind('admin', fn () => AuditLog::erasePerson('user', 1));
    expect(DB::table('audit_log_personal')->whereNotNull('value')->where('slot', 'actor')->pluck('value')->all())->toBe(['{"id":"1","name":"Root","type":"admins"}']);
});

it('knows an API user in a process that saw no other guard', function (): void {
    auditApp(TOKEN_GUARD);
    app()->bind(ActorResolver::class, GuardActorResolver::class);
    Auth::viaRequest('token-like', fn () => userOne());
    auditRequest();
    behind('sanctum', fn () => AuditLog::audit('a.b', userOne()));

    expect(AuditLog::erasePerson('user', 1)->values)->toBe(4)
        ->and(DB::table('audit_log_personal')->whereNotNull('value')->count())->toBe(0);
});

it('takes the only provider when the default guard has none, and asks when there are several', function (): void {
    $api = [...TOKEN_GUARD, 'auth.defaults.guard' => 'sanctum'];
    auditApp([...$api, 'auth.providers' => ['users' => ['driver' => 'eloquent', 'model' => User::class]]]);
    app()->bind(ActorResolver::class, GuardActorResolver::class);
    Auth::viaRequest('token-like', fn () => userOne());
    auditRequest();
    expect(actorTypeOf(AuditLog::audit('a.b')))->toBe('user');

    twoGuards($api);
    expect(fn () => AuditLog::audit('a.b'))->toThrow(InvalidAuditConfiguration::class, 'user_provider');

    twoGuards([...$api, 'fancy-audit-log.user_provider' => 'users']);
    expect(actorTypeOf(AuditLog::audit('a.b')))->toBe('user');
});

it('does not take a subclass for its parent', function (): void {
    // The usual way to write it: class Admin extends User, with a table and ids of its own.
    auditApp(['auth.providers.admins.model' => SubUser::class]);
    AuditLog::audit('a.b', userOne());
    AuditLog::audit('a.b', userOne(SubUser::class));
    expect(DB::table('audit_log_personal')->orderBy('seq')->pluck('person_type')->all())->toBe(['user', 'admins']);

    // One that no provider names is still a person, under a name of its own.
    auditApp();
    AuditLog::audit('a.b', userOne(SubUser::class));
    AuditLog::audit('a.b', Subject::of(SubUser::class, 1));
    expect(DB::table('audit_log_personal')->pluck('person_type')->all())->toBe([SubUser::class, SubUser::class])
        ->and(json_encode(DB::table('audit_log_entries')->pluck('subject_id')))->toBe('[null,null,null]')
        ->and(AuditLog::erasePerson(SubUser::class, 1)->values)->toBe(2);

    // Or the app says that they share their ids.
    auditApp(['fancy-audit-log.person_types' => ['user', SubUser::class => 'user']]);
    AuditLog::audit('a.b', userOne(SubUser::class));
    expect(DB::table('audit_log_personal')->pluck('person_type')->all())->toBe(['user']);
});

it('tells the users of two providers without models apart by their guard', function (): void {
    $config = ['auth.providers' => ['users' => ['driver' => 'database', 'table' => 'users'], 'admins' => ['driver' => 'database', 'table' => 'users']], 'fancy-audit-log.listeners' => ['auth' => true]];
    auditApp($config);
    app()->bind(ActorResolver::class, GuardActorResolver::class);
    auditRequest();
    Auth::guard('admin')->setUser(new GenericUser(['id' => 1]));
    expect(actorTypeOf(behind('admin', fn () => AuditLog::audit('a.b'))))->toBe('admins');
    event(new Failed('admin', new GenericUser(['id' => 1]), []));
    expect(DB::table('audit_log_personal')->where('slot', 'subject')->pluck('person_type')->all())->toBe(['admins']);

    // With nothing to tell by, it is nobody and not somebody else.
    event(new Illuminate\Auth\Events\PasswordReset(new GenericUser(['id' => 1])));
    $body = json_decode(DB::table('audit_log_entries')->where('event', 'auth.password_reset')->value('body'));
    expect($body->actor)->kind->toBe('unknown')->reason->toBe('person_type_unknown')->and(TestApp::$reported->all)->not->toBe([]);
});

it('uses the same words in a resolver, a filter and an erasure', function (): void {
    $acting = auditApp();
    $acting->readable = ['42'];
    $acting->actor = Actor::person(User::class, 1);
    AuditLog::audit('a.b', Subject::of(User::class, 1));
    $log = AuditLog::forTenant('42');

    expect(DB::table('audit_log_personal')->distinct()->pluck('person_type')->all())->toBe(['user'])
        ->and($log->actor(Actor::person(User::class, 1))->page()->entries)->toHaveCount(1)
        ->and($log->subject(User::class, 1)->page()->entries)->toHaveCount(1)
        ->and(AuditLog::erasePerson(User::class, 1)->values)->toBe(2);
});

it('refuses to erase a kind of person it has never heard of', function (): void {
    auditApp()->actor = Actor::person('user', 1);
    AuditLog::audit('a.b');

    // `users` is the likely slip, and "nothing found" would look like success.
    expect(fn () => AuditLog::erasePerson('users', 1))->toThrow(AuditRefused::class, 'users')
        ->and(AuditLog::erasePerson('user', 1)->values)->toBe(1)
        ->and(AuditLog::erasePerson('user', 1)->values)->toBe(0);
});
