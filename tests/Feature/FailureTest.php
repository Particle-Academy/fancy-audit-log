<?php

declare(strict_types=1);

use FancyAuditLog\Actor;
use FancyAuditLog\AuditRefused;
use FancyAuditLog\AuditWriteFailed;
use FancyAuditLog\ChainDamaged;
use FancyAuditLog\InvalidAuditConfiguration;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Laravel\Events\EntryNotSaved;
use FancyAuditLog\Laravel\EventSettings;
use FancyAuditLog\RedactionRule;
use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;

const REPORT = ['fancy-audit-log.on_failure' => ['default' => 'report']];

it('fails the action when an entry cannot be saved, by default', function (): void {
    auditApp();
    Schema::drop('audit_log_inbox');
    try {
        DB::transaction(function (): void {
            DB::table('invoices')->insert(['status' => 'void']);
            AuditLog::audit('invoice.voided');
        });
        $this->fail('nothing was thrown');
    } catch (AuditWriteFailed $e) {
        expect($e->event)->toBe('invoice.voided')->and($e->getPrevious())->toBeNull();
    }
    expect(DB::table('invoices')->count())->toBe(0);
});

it('lets the action go on and reports it, when set to', function (): void {
    $lines = [];
    auditApp([...REPORT, 'fancy-audit-log.failure_channel' => 'security', 'logging.channels.security' => ['driver' => 'custom', 'via' => function () use (&$lines) {
        return new Monolog\Logger('security', [new class($lines) extends Monolog\Handler\AbstractProcessingHandler
        {
            public function __construct(public array &$lines)
            {
                parent::__construct();
            }

            protected function write(Monolog\LogRecord $record): void
            {
                $this->lines[] = $record->message.json_encode($record->context);
            }
        }]);
    }]]);
    $heard = [];
    Event::listen(EntryNotSaved::class, function (EntryNotSaved $e) use (&$heard): void { $heard[] = $e; });
    Schema::drop('audit_log_inbox');
    DB::transaction(function (): void {
        DB::table('invoices')->insert(['status' => 'void']);
        expect(AuditLog::audit('invoice.voided', payload: ['note' => 'planted']))->toBeNull();
        // On PostgreSQL this second statement fails unless a savepoint went round the first failure.
        DB::table('invoices')->insert(['status' => 'void']);
    });
    [$reported] = TestApp::$reported->all;

    expect(DB::table('invoices')->count())->toBe(2)
        ->and($reported)->toBeInstanceOf(AuditWriteFailed::class)->and($reported->entryId)->toMatch('/^[0-9a-f]{32}$/')
        ->and($heard)->toHaveCount(1)->and($heard[0]->entryId)->toBe($reported->entryId)->and($heard[0]->event)->toBe('invoice.voided')
        ->and($lines)->toHaveCount(1)->and($lines[0])->toContain($reported->entryId)->not->toContain('planted');
});

it('puts no value in any exception, whatever fails', function (string $mode): void {
    auditApp($mode === 'report' ? REPORT : []);
    Schema::drop('audit_log_inbox');
    $caught = null;
    try {
        AuditLog::audit('invoice.voided', payload: ['note' => 'planted-value', 'password' => 'planted-secret']);
    } catch (Throwable $e) {
        $caught = $e;
    }
    $caught ??= TestApp::$reported->all[0];
    $trace = '';
    foreach ($caught->getTrace() as $frame) {
        $trace .= serialize(array_map(fn ($a) => is_object($a) ? $a::class : $a, $frame['args'] ?? []));
    }

    expect($caught)->toBeInstanceOf(AuditWriteFailed::class)
        ->and((string) $caught)->not->toContain('planted')
        ->and($trace)->not->toContain('planted');
})->with(['fail', 'report']);

it('writes to the error log when reporting fails too', function (): void {
    auditApp(REPORT);
    TestApp::$reported->throws = new RuntimeException('no handler');
    Schema::drop('audit_log_inbox');
    $file = tempnam(sys_get_temp_dir(), 'audit');
    $before = ini_set('error_log', $file);
    try {
        AuditLog::audit('invoice.voided', payload: ['note' => 'planted']);
    } finally {
        ini_set('error_log', (string) $before);
    }
    $log = (string) file_get_contents($file);
    unlink($file);

    expect($log)->toContain('fancy-audit-log: Audit entry')->toContain('invoice.voided')->not->toContain('planted')
        ->and(substr_count(trim($log), "\n"))->toBe(0);
});

it('does not loop when a listener audits the failure to audit', function (): void {
    auditApp(REPORT);
    $calls = 0;
    Event::listen(EntryNotSaved::class, function () use (&$calls): void {
        $calls++;
        AuditLog::audit('audit.failed');
    });
    Schema::drop('audit_log_inbox');
    $before = ini_set('error_log', $file = tempnam(sys_get_temp_dir(), 'audit'));
    AuditLog::audit('invoice.voided');
    ini_set('error_log', (string) $before);
    unlink($file);

    expect($calls)->toBe(1);
});

it('treats a refused call as the setting says', function (): void {
    auditApp();
    expect(fn () => AuditLog::audit('audit_log.pruned', payload: ['upTo' => 5]))->toThrow(AuditRefused::class);

    auditApp(REPORT);
    expect(AuditLog::audit('audit_log.pruned', payload: ['upTo' => 5]))->toBeNull()
        ->and(TestApp::$reported->all[0]->getMessage())->toContain('belong to the audit log')
        ->and(DB::table('audit_log_inbox')->count() + DB::table('audit_log_entries')->count())->toBe(0);
});

it('reports a redaction rule that threw, and keeps the entry', function (): void {
    auditApp();
    app()->instance(RedactionRule::class, new class implements RedactionRule
    {
        public function shouldRedact(string $path, string $key, mixed $value): bool
        {
            throw new LogicException("cannot handle {$value}");
        }
    });
    $body = auditBody(AuditLog::audit('invoice.voided', payload: ['a' => 'planted']));

    expect($body->payload)->toBe('[redacted]')
        ->and(TestApp::$reported->all)->toHaveCount(1)
        ->and((string) TestApp::$reported->all[0])->toContain('LogicException')->not->toContain('planted');
});

it('keeps an entry waiting when its chain cannot be sealed, and says so', function (): void {
    auditApp();
    AuditLog::audit('one.done');
    DB::table('audit_log_chains')->where('chain', 't:42')->update(['mac' => str_repeat('0', 64)]);
    $id = AuditLog::audit('two.done');

    // Sealing it would write a valid check value over the evidence.
    expect($id)->not->toBeNull()->and(DB::table('audit_log_inbox')->pluck('id')->all())->toBe([$id])
        ->and(TestApp::$reported->all[0])->toBeInstanceOf(ChainDamaged::class)
        ->and(auditProblems()['t:42'])->toBe('head_mismatch');
});

it('seals what was left waiting with the next write to the chain', function (): void {
    auditApp();
    AuditLog::audit('one.done');
    Schema::rename('audit_log_personal', 'hidden');
    app(FancyAuditLog\Tests\Support\Acting::class);
    auditRequest();
    AuditLog::audit('two.done');
    expect(DB::table('audit_log_inbox')->count())->toBe(1)->and((string) TestApp::$reported->all[0])->not->toContain('203.0.113.7');
    Schema::rename('hidden', 'audit_log_personal');
    AuditLog::audit('three.done');

    expect(auditEvents())->toBe(['one.done', 'two.done', 'three.done'])->and(array_filter(auditProblems()))->toBe([]);
});

it('goes on verifying and sealing after the application key is rotated', function (): void {
    auditApp();
    AuditLog::audit('one.done');
    $old = config('app.key');
    foreach ([[[$old], null], [[], 'head_mismatch']] as [$previous, $problem]) {
        config(['app.key' => 'base64:'.base64_encode(str_repeat($previous === [] ? 'y' : 'n', 32)), 'app.previous_keys' => $previous]);
        foreach ([FancyAuditLog\HeadKeys::class, FancyAuditLog\Verifier::class, FancyAuditLog\Sealer::class] as $class) {
            app()->forgetInstance($class);
        }
        expect(auditProblems()['t:42'])->toBe($problem);
    }
});

it('picks a setting by exact name, then by the longest pattern', function (): void {
    $settings = new EventSettings(['default' => 'fail', 'events' => ['billing.*' => 'report', 'billing.refund.*' => 'fail', 'billing.refund.note' => 'report', '*.viewed' => 'report']], []);

    expect(array_map($settings->onFailure(...), ['billing.paid', 'billing.refund.made', 'billing.refund.note', 'xbilling.paid', 'report.viewed', 'other']))
        ->toBe(['report', 'fail', 'report', 'fail', 'report', 'fail'])
        ->and($settings->onRollback('billing.paid'))->toBe('with_action');
});
