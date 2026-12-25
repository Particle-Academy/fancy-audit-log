<?php

declare(strict_types=1);

namespace FancyAuditLog\Tests\Support;

use FancyAuditLog\Clock;
use Illuminate\Auth\AuthServiceProvider;
use Illuminate\Config\Repository;
use Illuminate\Container\Container;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Database\DatabaseServiceProvider;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Encryption\EncryptionServiceProvider;
use Illuminate\Events\EventServiceProvider;
use Illuminate\Filesystem\FilesystemServiceProvider;
use Illuminate\Foundation\Application;
use Illuminate\Hashing\HashServiceProvider;
use Illuminate\Routing\RoutingServiceProvider;
use Illuminate\Session\SessionServiceProvider;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Schema;
use Monolog\Handler\NullHandler;
use RuntimeException;

/**
 * A hand-built Laravel kernel (no orchestra/testbench), as fancy-sign's.
 * In-memory SQLite unless AUDIT_TEST_DRIVER asks for another database, and
 * then only one whose name says it was made for this and is thrown away after.
 */
final class TestApp
{
    public const KEY = 'kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk';

    private const THROWAWAY = '/^fancy_audit_log_test_[a-z0-9_]+\z/';

    public static ?FrozenClock $clock = null;

    public static ?Reported $reported = null;

    private static ?Application $previous = null;

    /**
     * @param  array<string, mixed>  $config  dotted keys merged over the defaults
     * @param  bool  $fresh  false joins tables that are already there, for a second process
     * @param  list<class-string>  $providers  registered before this package's
     */
    public static function boot(array $config = [], bool $fresh = true, array $providers = [], bool $frozen = true): Application
    {
        $base = sys_get_temp_dir().DIRECTORY_SEPARATOR.'fancy-audit-log-tests';
        if (! is_dir($base.'/config')) {
            mkdir($base.'/config', 0777, true);
        }
        self::close();
        $app = self::$previous = new Application($base);
        $app->useConfigPath($base.'/config');
        Container::setInstance($app);
        Facade::clearResolvedInstances();
        Facade::setFacadeApplication($app);
        Model::clearBootedModels();

        $repository = new Repository([
            'app' => ['key' => 'base64:'.base64_encode(self::KEY), 'cipher' => 'AES-256-CBC', 'env' => 'testing', 'debug' => false, 'url' => 'https://app.example.test'],
            'database' => ['default' => 'main', 'connections' => ['main' => self::connection()]],
            'logging' => ['default' => 'null', 'channels' => ['null' => ['driver' => 'monolog', 'handler' => NullHandler::class]]],
            'session' => ['driver' => 'array', 'lifetime' => 120, 'expire_on_close' => false, 'encrypt' => false, 'cookie' => 'test', 'path' => '/', 'domain' => null, 'secure' => false, 'http_only' => true, 'same_site' => 'lax', 'lottery' => [0, 100]],
            'hashing' => ['driver' => 'bcrypt', 'bcrypt' => ['rounds' => 4]],
            'auth' => [
                'defaults' => ['guard' => 'web'],
                'guards' => ['web' => ['driver' => 'session', 'provider' => 'users'], 'admin' => ['driver' => 'session', 'provider' => 'admins']],
                'providers' => ['users' => ['driver' => 'eloquent', 'model' => User::class], 'admins' => ['driver' => 'eloquent', 'model' => Admin::class]],
            ],
        ]);
        foreach ($config as $key => $value) {
            $repository->set($key, $value);
        }
        $app->instance('config', $repository);
        self::$reported = new Reported();
        $app->instance(ExceptionHandler::class, self::$reported);
        if ($frozen) {
            self::$clock = new FrozenClock();
            $app->instance(Clock::class, self::$clock);
        }

        foreach ([EventServiceProvider::class, \Illuminate\Log\LogServiceProvider::class, FilesystemServiceProvider::class, DatabaseServiceProvider::class, EncryptionServiceProvider::class, \Illuminate\Cookie\CookieServiceProvider::class,
            HashServiceProvider::class, SessionServiceProvider::class, AuthServiceProvider::class, RoutingServiceProvider::class,
            ...$providers, \FancyAuditLog\Laravel\AuditLogServiceProvider::class] as $provider) {
            $app->register($provider);
        }
        Model::setConnectionResolver($app['db']);
        Model::setEventDispatcher($app['events']);
        if ($fresh) {
            self::tables();
        }
        $app->boot();

        return $app;
    }

    /** Closes the last kernel's connections. A database server allows only so many, and other apps need them too. */
    public static function close(): void
    {
        if (self::$previous?->resolved('db')) {
            foreach (self::$previous['db']->getConnections() as $connection) {
                $connection->disconnect();
            }
        }
        self::$previous = null;
    }

    /** Our own tables and one of an app's. Only ever in memory or in a throwaway database. */
    private static function tables(): void
    {
        foreach (glob(dirname(__DIR__, 2).'/database/migrations/*.php') ?: [] as $file) {
            $migration = require $file;
            $migration->down();
            $migration->up();
        }
        Schema::dropIfExists('invoices');
        Schema::create('invoices', function (Blueprint $t): void {
            $t->id();
            $t->string('status', 20);
        });
        Schema::dropIfExists('users');
        Schema::create('users', function (Blueprint $t): void {
            $t->id();
            $t->string('name');
            $t->string('email');
            $t->string('password');
        });
    }

    public static function driver(): string
    {
        return getenv('AUDIT_TEST_DRIVER') ?: 'sqlite';
    }

    /** @return array<string, mixed> */
    public static function connection(): array
    {
        if (self::driver() === 'sqlite') {
            return ['driver' => 'sqlite', 'database' => getenv('AUDIT_TEST_SQLITE') ?: ':memory:', 'prefix' => '', 'foreign_key_constraints' => true];
        }
        $database = (string) getenv('AUDIT_TEST_DATABASE');
        if (preg_match(self::THROWAWAY, $database) !== 1) {
            throw new RuntimeException('These tests drop tables. They run only on a database named fancy_audit_log_test_*, made for them.');
        }
        $settings = [
            'driver' => self::driver(), 'host' => getenv('AUDIT_TEST_HOST') ?: '127.0.0.1', 'port' => getenv('AUDIT_TEST_PORT'),
            'database' => $database, 'username' => getenv('AUDIT_TEST_USERNAME'), 'password' => getenv('AUDIT_TEST_PASSWORD'), 'prefix' => '',
        ];

        return $settings + (self::driver() === 'pgsql'
            ? ['charset' => 'utf8', 'search_path' => 'public', 'sslmode' => 'prefer']
            : ['charset' => 'utf8mb4', 'collation' => 'utf8mb4_unicode_ci', 'strict' => true]);
    }
}
