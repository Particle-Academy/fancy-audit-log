<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Console;

use FancyAuditLog\AuditWriteFailed;
use FancyAuditLog\Chains;
use FancyAuditLog\InboxDesk;
use FancyAuditLog\Limits;
use FancyAuditLog\Sealer;
use FancyAuditLog\Store;
use FancyAuditLog\Text;
use FancyAuditLog\VerificationReport;
use FancyAuditLog\Verifier;
use Illuminate\Console\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Throwable;

/** Checks stored chains. Any problem at all is a non-zero exit, and what was visited is always printed. */
final class VerifyCommand extends Command
{
    protected $signature = 'audit-log:verify
        {--tenant= : Only this tenant\'s chain}
        {--unassigned : Only the unassigned chain}
        {--since-last : Continue from the last good entry. Quick, and does not recheck older entries}';

    protected $description = 'Verify the audit log, and name what is wrong with each chain, the worst first';

    public function handle(Store $store, Sealer $sealer, Verifier $verifier, Limits $limits): int
    {
        $tenant = $this->option('tenant');
        if ($tenant !== null && $this->option('unassigned')) {
            $this->error('Choose --tenant or --unassigned, not both.');

            return self::INVALID;
        }
        $only = $tenant !== null ? Chains::tenant((string) $tenant) : ($this->option('unassigned') ? Chains::UNASSIGNED : null);
        $sinceLast = (bool) $this->option('since-last');

        $unsealed = 0;
        foreach ($only === null ? $store->chainsWaiting() : array_intersect($store->chainsWaiting(), [$only]) as $chain) {
            try {
                $sealer->sealAll($chain);
            } catch (Throwable $e) {
                $unsealed++;
                $this->warn('Waiting entries of ['.self::name($chain).'] could not be sealed: '.AuditWriteFailed::describe($e).'.');
            }
        }

        // One tenant's verdict leans on the platform chain, so that one is always checked with it.
        $reports = $only === null ? $verifier->all($sinceLast) : [$verifier->chain(Chains::PLATFORM, $sinceLast), $verifier->chain($only, $sinceLast)];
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

        return $failed + $unsealed === 0 ? self::SUCCESS : self::FAILURE;
    }

    private function describe(VerificationReport $r): void
    {
        $name = self::name($r->chain);
        $where = $r->problemSeq === null ? '' : ' at entry '.number_format($r->problemSeq);
        match (true) {
            $r->ok => $this->info("[{$name}] verified to entry ".number_format($r->headSeq).", head {$r->headHash}".($r->full ? '' : ' (since the last run)')),
            // It ranks last, so when it is the verdict every other check passed. A short run did not look at every entry.
            $r->problem === Verifier::NOT_VERIFIABLE => $this->error("[{$name}] FAILED{$where}: {$r->problem}.".($r->full ? ' The chain itself is good.' : ' Nothing else was found since the last run.')),
            $r->problemSeq === null => $this->error("[{$name}] FAILED: {$r->problem}. ".number_format($r->checked).' entries were checked and are good.'),
            default => $this->error("[{$name}] FAILED{$where}: {$r->problem}. ".number_format($r->checked).' entries before it are good.'),
        };
        foreach (array_slice($r->problems, 1) as $also) {
            $this->error('  also'.($also['seq'] === null ? '' : ' at entry '.number_format($also['seq'])).": {$also['problem']}");
        }
        foreach (array_column($r->problems, 'problem') as $problem) {
            $this->explain($problem);
        }
        foreach ($r->refused as $row) {
            $this->warn("  inbox row {$row} was refused: this package did not write it, or it was changed. It is not part of the log. Look at it, then run ".InboxDesk::command($row).'.');
        }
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

    private function explain(string $problem): void
    {
        match ($problem) {
            Verifier::NOT_VERIFIABLE => $this->warn('  The keyed check of that entry was made with an application key that is no longer listed, or was changed. If you removed a key from app.previous_keys, list it again and run this again.'),
            Verifier::ERASURE_UNDONE => $this->warn('  A personal value that was erased is there again. If a backup was restored, erase the people again who were erased since it was made.'),
            default => null,
        };
    }

    /** A name from the inbox can be anybody's text. */
    private static function name(string $chain): string
    {
        return OutputFormatter::escape(Text::shown($chain));
    }
}
