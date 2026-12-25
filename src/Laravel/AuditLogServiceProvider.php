<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\ActorResolver;
use FancyAuditLog\AuditReadPolicy;
use FancyAuditLog\Chains;
use FancyAuditLog\Clock;
use FancyAuditLog\DenyReads;
use FancyAuditLog\EntryBuilder;
use FancyAuditLog\Eraser;
use FancyAuditLog\HeadKeys;
use FancyAuditLog\InvalidAuditConfiguration;
use FancyAuditLog\Laravel\Compliance\AuditLogRegistrant;
use FancyAuditLog\Laravel\Console\PruneCommand;
use FancyAuditLog\Laravel\Console\VerifyCommand;
use FancyAuditLog\Laravel\Listeners\AuthListener;
use FancyAuditLog\Laravel\Listeners\PasskeyListener;
use FancyAuditLog\Limits;
use FancyAuditLog\Pruner;
use FancyAuditLog\Reader;
use FancyAuditLog\RedactionRule;
use FancyAuditLog\Redactor;
use FancyAuditLog\Sealer;
use FancyAuditLog\Store;
use FancyAuditLog\SystemClock;
use FancyAuditLog\TenantResolver;
use FancyAuditLog\Verifier;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Database\Events\TransactionCommitted;
use Illuminate\Database\Events\TransactionRolledBack;
use Illuminate\Support\ServiceProvider;

/**
 * Wires the plain core into Laravel. Bind your own ActorResolver,
 * TenantResolver, AuditReadPolicy, RedactionRule or Clock to change any of
 * them. It ships no routes: your controller, your sign-in rules.
 */
final class AuditLogServiceProvider extends ServiceProvider
{
    private const COMPLIANCE = 'FancyCompliance\DataRights\DataRightsManager';

    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../../config/fancy-audit-log.php', 'fancy-audit-log');

        $this->app->bindIf(ActorResolver::class, GuardActorResolver::class);
        $this->app->bindIf(TenantResolver::class, NoTenantResolver::class);
        $this->app->bindIf(AuditReadPolicy::class, DenyReads::class);
        $this->app->singletonIf(Clock::class, SystemClock::class);

        $this->app->singleton(Limits::class, fn (Application $app): Limits => Limits::of((array) $app['config']->get('fancy-audit-log.limits', [])));
        $this->app->singleton(EventSettings::class, fn (Application $app): EventSettings => new EventSettings(
            (array) $app['config']->get('fancy-audit-log.on_failure', []), (array) $app['config']->get('fancy-audit-log.on_rollback', [])));
        $this->app->singleton(HeadKeys::class, fn (Application $app): HeadKeys => new HeadKeys(
            (string) $app['config']->get('app.key'), (array) $app['config']->get('app.previous_keys', [])));
        $this->app->singleton(PersonTypes::class, fn (Application $app): PersonTypes => new PersonTypes($app['config']));
        $this->app->singleton(AfterTransaction::class);
        $this->app->singleton(FailureReporter::class, fn (Application $app): FailureReporter => new FailureReporter($app, $app['config']->get('fancy-audit-log.failure_channel')));
        $this->app->singleton(DatabaseStore::class, fn (Application $app): DatabaseStore => new DatabaseStore(
            fn () => $app['db']->connection($app['config']->get('fancy-audit-log.connection')), $app->make(Limits::class)));
        $this->app->alias(DatabaseStore::class, Store::class);

        $this->app->singleton(Redactor::class, fn (Application $app): Redactor => new Redactor(
            $app->make(Limits::class),
            array_values((array) $app['config']->get('fancy-audit-log.redaction.not_secret', [])),
            array_values((array) $app['config']->get('fancy-audit-log.redaction.personal_keys', [])),
            $app->bound(RedactionRule::class) ? $app->make(RedactionRule::class) : null,
        ));
        $this->app->singleton(EntryBuilder::class, fn (Application $app): EntryBuilder => new EntryBuilder(
            $app->make(Limits::class), $app->make(Redactor::class), $app->make(PersonTypes::class)->all()));
        $this->app->singleton(Sealer::class);
        $this->app->singleton(Verifier::class);
        $this->app->singleton(Eraser::class, fn (Application $app): Eraser => new Eraser($app->make(Store::class), $app->make(Sealer::class),
            $app->make(HeadKeys::class), $app->make(Limits::class), (bool) $app['config']->get('fancy-audit-log.erasure.pseudonym', true)));
        $this->app->singleton(Pruner::class, fn (Application $app): Pruner => new Pruner($app->make(Store::class), $app->make(Sealer::class),
            $app->make(Verifier::class), $app->make(Clock::class), $app->make(Limits::class), (bool) $app['config']->get('fancy-audit-log.prune.verify_first', true)));
        // Not a singleton: the policy may depend on the request.
        $this->app->bind(Reader::class);
        $this->app->bind(RequestNetwork::class, fn (Application $app): RequestNetwork => new RequestNetwork($app, $app->make(Limits::class),
            (bool) $app['config']->get('fancy-audit-log.network.ip', true), (bool) $app['config']->get('fancy-audit-log.network.user_agent', true)));
        $this->app->singleton(Writer::class, fn (Application $app): Writer => new Writer($app->make(DatabaseStore::class), $app->make(Sealer::class),
            $app->make(AfterTransaction::class), $app->make(FailureReporter::class), $app['db'], $app['config'], $app->make(Limits::class),
            (bool) $app['config']->get('fancy-audit-log.keep_on_main_connection', false)));
        $this->app->singleton(AuditLogManager::class, fn (Application $app): AuditLogManager => new AuditLogManager($app, $app->make(DatabaseStore::class),
            $app->make(EntryBuilder::class), $app->make(Writer::class), $app->make(EventSettings::class), $app->make(FailureReporter::class),
            $app->make(PersonTypes::class), $app->make(RequestNetwork::class), $app->make(Clock::class), self::singleTenant($app)));

        if (class_exists(self::COMPLIANCE)) {
            $this->callAfterResolving(self::COMPLIANCE, function (object $rights, Application $app): void {
                if ($app['config']->get('fancy-audit-log.compliance.enabled', true)) {
                    $rights->register(new AuditLogRegistrant($app));
                }
            });
        }
    }

    public function boot(): void
    {
        // A setting that cannot be honoured stops the boot, not the first audited action.
        $this->app->make(Limits::class);
        $this->app->make(EventSettings::class);
        self::singleTenant($this->app);
        PruneCommand::assertConfigured($this->app['config']);

        $this->loadMigrationsFrom(__DIR__.'/../../database/migrations');
        $this->publishes([__DIR__.'/../../config/fancy-audit-log.php' => $this->app->configPath('fancy-audit-log.php')], 'fancy-audit-log-config');
        $this->publishesMigrations([__DIR__.'/../../database/migrations' => $this->app->databasePath('migrations')], 'fancy-audit-log-migrations');
        $this->commands([VerifyCommand::class, PruneCommand::class]);

        $events = $this->app['events'];
        $events->listen([TransactionCommitted::class, TransactionRolledBack::class], fn (TransactionCommitted|TransactionRolledBack $e) => $this->app->make(AfterTransaction::class)->ended($e));
        $this->app->terminating(fn () => $this->app->make(AfterTransaction::class)->flushIdle());

        // By name, so that neither package has to be there.
        foreach (['auth' => AuthListener::class, 'passkeys' => PasskeyListener::class] as $group => $listener) {
            if ($this->app['config']->get("fancy-audit-log.listeners.{$group}", false)) {
                foreach ($listener::EVENTS as $event => $method) {
                    $events->listen($event, [$listener, $method]);
                }
            }
        }
    }

    private static function singleTenant(Application $app): ?string
    {
        if ($app['config']->get('fancy-audit-log.tenancy.enabled', true)) {
            return null;
        }
        $name = $app['config']->get('fancy-audit-log.tenancy.single', 'app');
        if (! is_string($name) || $name === '') {
            throw new InvalidAuditConfiguration('The audit log setting [tenancy.single] names the one tenant of an app without tenants.');
        }
        Chains::tenant($name);

        return $name;
    }
}
