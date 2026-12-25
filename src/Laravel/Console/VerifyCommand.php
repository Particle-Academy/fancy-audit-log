<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Console;

use FancyAuditLog\Chains;
use FancyAuditLog\Limits;
use FancyAuditLog\Sealer;
use FancyAuditLog\Store;
use FancyAuditLog\VerificationReport;
use FancyAuditLog\Verifier;
use Illuminate\Console\Command;
use Throwable;

/** Checks stored chains. Any problem at all is a non-zero exit, and what was visited is always printed. */
final class VerifyCommand extends Command
{
    protected $signature = 'audit-log:verify
        {--tenant= : Only this tenant\'s chain}
        {--unassigned : Only the unassigned chain}
        {--since-last : Continue from the last good entry. Quick, and does not recheck older entries}';

    protected $description = 'Verify the audit log, and name the first problem in each chain';

    public function handle(Store $store, Sealer $sealer, Verifier $verifier, Limits $limits): int
    {
        $tenant = $this->option('tenant');
        if ($tenant !== null && $this->option('unassigned')) {
            $this->error('Choose --tenant or --unassigned, not both.');

            return self::INVALID;
        }
        $only = $tenant !== null ? Chains::tenant((string) $tenant) : ($this->option('unassigned') ? Chains::UNASSIGNED : null);
        $sinceLast = (bool) $this->option('since-last');

        foreach ($only === null ? $store->chainsWaiting() : array_intersect($store->chainsWaiting(), [$only]) as $chain) {
            try {
                $sealer->sealAll($chain);
            } catch (Throwable $e) {
                // Reported below as waiting entries, next to whatever the walk finds.
                $this->warn("Waiting entries of [{$chain}] could not be sealed: ".get_debug_type($e).'.');
            }
        }

        $reports = $only === null ? $verifier->all($sinceLast) : [$verifier->chain($only, $sinceLast)];
        foreach ($reports as $report) {
            $this->describe($report);
        }
        $failed = count(array_filter($reports, static fn (VerificationReport $r): bool => ! $r->ok));
        $waiting = array_sum(array_map(static fn (VerificationReport $r): int => $r->waiting, $reports));
        $this->line(sprintf('Visited %s chains and %s entries. %s with a problem, %s entries waiting.',
            number_format(count($reports)), number_format(array_sum(array_map(static fn (VerificationReport $r): int => $r->checked, $reports))), number_format($failed), number_format($waiting)));
        if ($reports === []) {
            $this->warn('There are no chains. If this app has audited anything before, its audit tables were emptied.');
        }
        if ($sinceLast && $reports !== []) {
            $this->line('Entries before the last good position were not rechecked. Schedule a run without --since-last as well.');
        }

        return $failed === 0 ? self::SUCCESS : self::FAILURE;
    }

    private function describe(VerificationReport $r): void
    {
        $where = $r->problemSeq === null ? '' : ' at entry '.number_format($r->problemSeq);
        $r->ok
            ? $this->info("[{$r->chain}] verified to entry ".number_format($r->headSeq).", head {$r->headHash}".($r->full ? '' : ' (since the last run)'))
            : $this->error("[{$r->chain}] FAILED{$where}: {$r->problem}. ".number_format($r->checked).' entries before it are good.');
        if ($r->waiting > 0) {
            $this->warn("  {$r->waiting} entries wait to join the chain, the oldest since {$r->oldestWaiting}. The chain does not protect them yet.");
        }
        if ($r->erased > 0) {
            $this->line("  {$r->erased} personal values were erased, each covered by an erasure entry.");
        }
        if ($r->clockWentBack > 0) {
            $this->line("  The clock moved backwards {$r->clockWentBack} times. The order of entries does not depend on it.");
        }
    }
}
