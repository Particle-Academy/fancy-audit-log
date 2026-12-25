<?php

declare(strict_types=1);

/*
 * One writer of the two-writer test, in a process of its own:
 *
 *     php writer.php <name> <entries> <go file>
 *
 * It starts when the go file appears, writes its entries, and prints their ids
 * and how many problems were reported as JSON.
 */

use FancyAuditLog\Laravel\AuditLog;
use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Support\Facades\DB;

require __DIR__.'/../../vendor/autoload.php';
require __DIR__.'/functions.php';

[, $name, $entries, $go] = $argv;
$acting = auditApp(['fancy-audit-log.limits' => ['seal_retries' => 1]], frozen: false, fresh: false);
DB::connection()->getPdo();
echo "ready\n";
for ($waited = 0; ! is_file($go); $waited++) {
    if ($waited > 3000) {
        exit(3);
    }
    usleep(10_000);
}

$ids = [];
for ($n = 1; $n <= (int) $entries; $n++) {
    // A new tenant now and then: one that every writer races to open, and one of this writer's own.
    $acting->tenant = match ($n % 10) {
        0 => "new-{$n}", 5 => "new-{$n}-{$name}", default => '42'
    };
    $ids[] = $n % 2 === 0
        ? AuditLog::audit("writer.{$name}", payload: ['n' => $n])
        : DB::transaction(function () use ($name, $n): ?string {
            DB::table('invoices')->insert(['status' => $name]);

            return AuditLog::audit("writer.{$name}", payload: ['n' => $n]);
        });
}

echo json_encode(['ids' => $ids, 'reported' => array_map(static fn (Throwable $e): string => $e->getMessage(), TestApp::$reported->all)]), "\n";
