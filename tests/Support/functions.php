<?php

declare(strict_types=1);

use FancyAuditLog\ActorResolver;
use FancyAuditLog\AuditReadPolicy;
use FancyAuditLog\Limits;
use FancyAuditLog\RedactedPayload;
use FancyAuditLog\RedactionRule;
use FancyAuditLog\Redactor;
use FancyAuditLog\TenantResolver;
use FancyAuditLog\Tests\Support\Acting;
use FancyAuditLog\Tests\Support\TestApp;
use FancyAuditLog\Verifier;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Illuminate\Support\Facades\DB;

/** Names shared by the tests. Loaded once by Pest.php, and by the writer script on its own. */
function auditRedact(array|stdClass $payload, array $limits = [], ?RedactionRule $rule = null): RedactedPayload
{
    return new Redactor(Limits::of($limits), rule: $rule)->payload($payload);
}

/** A fresh app in which the test says who acts and for which tenant. */
function auditApp(array $config = [], array $providers = [], bool $frozen = true, bool $fresh = true): Acting
{
    $app = TestApp::boot($config, $fresh, $providers, $frozen);
    $acting = new Acting();
    $app->instance(ActorResolver::class, $acting);
    $app->instance(TenantResolver::class, $acting->tenants());
    $app->instance(AuditReadPolicy::class, $acting);

    return $acting;
}

/** The current request, on a matched route. */
function auditRequest(string $ip = '203.0.113.7', string $userAgent = 'Example/1.0'): void
{
    $request = Request::create('/invoices', 'POST', server: ['REMOTE_ADDR' => $ip, 'HTTP_USER_AGENT' => $userAgent]);
    $request->setRouteResolver(static fn (): Route => new Route('POST', '/invoices', static fn () => null));
    app()->instance('request', $request);
}

function auditRow(string $id): ?array
{
    $row = DB::table('audit_log_entries')->where('id', $id)->first();

    return $row === null ? null : (array) $row;
}

/** The stored body of an entry, decoded. */
function auditBody(string $id): stdClass
{
    return json_decode(auditRow($id)['body'] ?? throw new RuntimeException("entry {$id} is not sealed"), false, 512, JSON_THROW_ON_ERROR);
}

/** @return array<string, string|null> the problem per chain, null when it is good */
function auditProblems(bool $sinceLast = false): array
{
    $problems = [];
    foreach (app(Verifier::class)->all($sinceLast) as $report) {
        $problems[$report->chain] = $report->problem;
    }

    return $problems;
}

/** @return list<string> the events of a chain, in order */
function auditEvents(string $chain = 't:42'): array
{
    return DB::table('audit_log_entries')->where('chain', $chain)->orderBy('seq')->pluck('event')->all();
}

/** Everything the database holds, as text, to search for something that must not be there. */
function auditEverything(): string
{
    $all = '';
    foreach (['chains', 'inbox', 'entries', 'personal'] as $table) {
        $all .= json_encode(DB::table("audit_log_{$table}")->get(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    return $all;
}

/** Runs a console command and returns its exit code and output. */
function auditCommand(string $class, array $input = []): array
{
    $command = app($class);
    $command->setLaravel(app());
    $output = new Symfony\Component\Console\Output\BufferedOutput();
    $code = $command->run(new Symfony\Component\Console\Input\ArrayInput($input), $output);

    return [$code, $output->fetch()];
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

/** Everything an error tracker would send: messages, causes and arguments. */
function everythingIn(Throwable $e): string
{
    $text = '';
    for (; $e !== null; $e = $e->getPrevious()) {
        $text .= $e;
        foreach ($e->getTrace() as $frame) {
            foreach ($frame['args'] ?? [] as $arg) {
                $text .= $arg instanceof Throwable ? $arg->getMessage() : (is_object($arg) ? '' : json_encode($arg, JSON_PARTIAL_OUTPUT_ON_ERROR));
            }
        }
    }

    return $text;
}

/** The app starts again with these application keys. */
function auditKeys(string $current, array $previous): void
{
    $line = static fn (string $key): string => 'base64:'.base64_encode($key);
    config(['app.key' => $line($current), 'app.previous_keys' => array_map($line, $previous)]);
    foreach (['Keys', 'HeadKeys', 'Inbox', 'InboxDesk', 'Sealer', 'Verifier', 'Eraser', 'Laravel\Writer', 'Laravel\AuditLogManager'] as $class) {
        app()->forgetInstance("FancyAuditLog\\{$class}");
    }
    Illuminate\Support\Facades\Facade::clearResolvedInstances();
}
