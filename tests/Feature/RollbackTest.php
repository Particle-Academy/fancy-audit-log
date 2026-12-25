<?php

declare(strict_types=1);

use FancyAuditLog\InvalidAuditConfiguration;
use FancyAuditLog\Laravel\AfterTransaction;
use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

const KEEP = [
    'fancy-audit-log.on_failure' => ['default' => 'fail', 'events' => ['attempt.*' => 'report']],
    'fancy-audit-log.on_rollback' => ['default' => 'with_action', 'events' => ['attempt.*' => 'keep']],
];

it('commits and rolls back with the action', function (): void {
    auditApp();
    DB::beginTransaction();
    AuditLog::audit('invoice.voided');
    DB::rollBack();
    expect(auditEvents())->toBe([])->and(DB::table('audit_log_inbox')->count())->toBe(0);

    DB::beginTransaction();
    AuditLog::audit('invoice.voided');
    // Not sealed yet: that would hold the tenant's chain until the app is done.
    expect(DB::table('audit_log_inbox')->count())->toBe(1)->and(DB::table('audit_log_chains')->count())->toBe(0);
    DB::commit();
    expect(auditEvents())->toBe(['invoice.voided'])->and(DB::table('audit_log_inbox')->count())->toBe(0);
});

it('drops only what the inner rollback undid', function (): void {
    auditApp();
    DB::beginTransaction();
    AuditLog::audit('outer.done');
    DB::beginTransaction();
    AuditLog::audit('inner.done');
    DB::rollBack();
    DB::commit();

    expect(auditEvents())->toBe(['outer.done']);
});

it('keeps an entry through a rollback, as an attempt', function (Closure $run): void {
    auditApp(KEEP);
    $run(fn () => AuditLog::audit('attempt.transfer'));
    $row = DB::table('audit_log_entries')->where('event', 'attempt.transfer')->first();

    expect($row)->not->toBeNull()->and($row->outcome)->toBe('attempted')
        ->and(json_decode($row->body)->outcome)->toBe('attempted')
        ->and(array_filter(auditProblems()))->toBe([])->and(TestApp::$reported->all)->toBe([]);
})->with([
    'one transaction' => [function (Closure $audit): void {
        DB::beginTransaction();
        DB::table('invoices')->insert(['status' => 'x']);
        $audit();
        DB::rollBack();
    }],
    'an inner rollback, then an outer commit' => [function (Closure $audit): void {
        DB::beginTransaction();
        DB::table('invoices')->insert(['status' => 'x']);
        DB::beginTransaction();
        $audit();
        DB::rollBack();
        DB::table('invoices')->insert(['status' => 'x']);
        DB::commit();
        expect(DB::table('invoices')->count())->toBe(2);
    }],
    'both rolled back' => [function (Closure $audit): void {
        DB::beginTransaction();
        DB::beginTransaction();
        $audit();
        DB::rollBack();
        DB::rollBack();
    }],
    'an exception' => [function (Closure $audit): void {
        try {
            DB::transaction(function () use ($audit): void {
                DB::table('invoices')->insert(['status' => 'x']);
                $audit();
                throw new DomainException('refused');
            });
        } catch (DomainException) {
        }
    }],
    // Nobody knows at the time of the call that this one will commit.
    'a commit' => [function (Closure $audit): void {
        DB::transaction($audit);
    }],
]);

it('keeps the outcome a kept entry was given, unless it claims success', function (): void {
    auditApp(KEEP);
    DB::beginTransaction();
    $id = AuditLog::audit('attempt.transfer', outcome: 'refused');
    DB::rollBack();
    expect(auditBody($id)->outcome)->toBe('refused')
        // With no transaction open there is nothing to wait for.
        ->and(auditBody(AuditLog::audit('attempt.transfer'))->outcome)->toBe('succeeded');
});

it('does not write on SQLite until the outermost transaction ends', function (): void {
    auditApp(KEEP);
    DB::beginTransaction();
    DB::beginTransaction();
    AuditLog::audit('attempt.transfer');
    DB::rollBack();
    expect(DB::table('audit_log_inbox')->count())->toBe(0);
    DB::rollBack();
    expect(auditEvents())->toBe(['attempt.transfer']);
})->skip(fn () => TestApp::driver() !== 'sqlite', 'only SQLite has to wait');

it('commits a kept entry at once on a second connection', function (): void {
    auditApp(KEEP);
    DB::beginTransaction();
    DB::table('invoices')->insert(['status' => 'x']);
    AuditLog::audit('attempt.transfer');
    $settings = config('database.connections.main');
    config(['database.connections.other' => $settings]);
    // Another session sees it already, and it waits: its chain is sealed when this transaction ends.
    expect(DB::connection('other')->table('audit_log_inbox')->count())->toBe(1)
        ->and(DB::connection('other')->table('invoices')->count())->toBe(0);
    DB::rollBack();
    expect(auditEvents())->toBe(['attempt.transfer']);
})->skip(fn () => TestApp::driver() === 'sqlite', 'SQLite allows one writer');

it('refuses keep with fail on SQLite instead of weakening it', function (): void {
    auditApp(['fancy-audit-log.on_rollback' => ['default' => 'keep'], 'fancy-audit-log.on_failure' => ['default' => 'fail']]);

    expect(fn () => AuditLog::audit('invoice.voided'))->toThrow(InvalidAuditConfiguration::class, 'SQLite');
})->skip(fn () => TestApp::driver() !== 'sqlite', 'only SQLite cannot honour it');

it('reports a kept entry that could not be written later', function (): void {
    auditApp(KEEP);
    DB::beginTransaction();
    $id = AuditLog::audit('attempt.transfer');
    DB::rollBack();
    expect(auditBody($id)->event)->toBe('attempt.transfer');

    Schema::drop('audit_log_inbox');
    DB::beginTransaction();
    AuditLog::audit('attempt.transfer');
    DB::rollBack();
    expect(TestApp::$reported->all)->toHaveCount(1)->and(TestApp::$reported->all[0]->event)->toBe('attempt.transfer');
});

it('writes what still waits in memory when no event said the transaction ended', function (): void {
    auditApp(KEEP);
    app(AfterTransaction::class)->run(DB::connection(), fn () => AuditLog::audit('late.done'));
    AuditLog::audit('next.done');
    app(AfterTransaction::class)->run(DB::connection(), fn () => AuditLog::audit('last.done'));
    app()->terminate();

    expect(auditEvents())->toBe(['late.done', 'next.done', 'last.done']);
});

it('can keep on the main connection for a test suite', function (): void {
    auditApp([...KEEP, 'fancy-audit-log.keep_on_main_connection' => true]);
    DB::beginTransaction();
    AuditLog::audit('attempt.transfer');
    expect(DB::table('audit_log_inbox')->count())->toBe(1);
    DB::rollBack();
    expect(DB::table('audit_log_inbox')->count())->toBe(0);
});
