<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Console;

use FancyAuditLog\Chains;
use FancyAuditLog\Limits;
use FancyAuditLog\Pruner;
use FancyAuditLog\Store;
use FancyAuditLog\Verifier;
use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository;

/** Removes the oldest entries, by the app's own number of days. Off until one is set. */
final class PruneCommand extends Command
{
    protected $signature = 'audit-log:prune
        {--tenant= : Only this tenant\'s chain}
        {--dry-run : Say what would go, and remove nothing}';

    protected $description = 'Remove audit entries older than the configured number of days';

    public function handle(Store $store, Pruner $pruner, Verifier $verifier, Repository $config): int
    {
        $tenant = $this->option('tenant');
        $chains = $tenant === null ? array_values(array_diff($store->chains(), [Chains::PLATFORM])) : [Chains::tenant((string) $tenant)];
        $dryRun = (bool) $this->option('dry-run');
        $openings = $dryRun ? null : $verifier->openings();
        [$visited, $total, $failed] = [0, 0, 0];
        foreach ($chains as $chain) {
            $days = self::daysFor($config, $chain);
            if ($days === null) {
                continue;
            }
            $visited++;
            $result = $pruner->prune($chain, $days, $dryRun, $openings);
            if ($result->problem !== null) {
                $failed++;
                $this->error("[{$chain}] was not pruned: it fails verification ({$result->problem}). Run audit-log:verify.");

                continue;
            }
            $total += $result->count;
            $this->line("[{$chain}] ".($dryRun ? 'would remove ' : 'removed ').number_format($result->count)." entries from before {$result->before}.");
        }
        if ($visited === 0) {
            $this->line('Nothing to do: no chain has a number of days in fancy-audit-log.prune.');
        } else {
            $this->line(($dryRun ? 'Would remove ' : 'Removed ').number_format($total).' entries from '.number_format($visited).' chains.');
        }

        return $failed === 0 ? self::SUCCESS : self::FAILURE;
    }

    public static function assertConfigured(Repository $config): void
    {
        foreach (['days' => $config->get('fancy-audit-log.prune.days'), ...(array) $config->get('fancy-audit-log.prune.tenants', [])] as $name => $days) {
            if ($days !== null) {
                Limits::positive("prune.{$name}", $days);
            }
        }
    }

    private static function daysFor(Repository $config, string $chain): ?int
    {
        $tenants = (array) $config->get('fancy-audit-log.prune.tenants', []);
        $tenant = Chains::tenantOf($chain);
        // A tenant id may hold a dot, so it is never looked up as a config path.
        $days = $tenant !== null && array_key_exists($tenant, $tenants) ? $tenants[$tenant] : $config->get('fancy-audit-log.prune.days');

        return $days === null ? null : Limits::positive('prune.days', $days);
    }
}
