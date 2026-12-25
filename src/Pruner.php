<?php

declare(strict_types=1);

namespace FancyAuditLog;

use DateInterval;

/**
 * Removes the oldest unbroken run of entries, and first adds an entry that
 * says so. Never from the middle: that would look the same as tampering.
 */
final class Pruner
{
    public const PRUNED = 'audit_log.pruned';

    public function __construct(
        private readonly Store $store,
        private readonly Sealer $sealer,
        private readonly Verifier $verifier,
        private readonly Clock $clock,
        private readonly Limits $limits,
        /** Verify a chain before cutting it, so that pruning cannot remove the evidence of a problem. */
        private readonly bool $verifyFirst = true,
    ) {}

    /** @param Openings|null $openings the same for every chain, so read it once when pruning many */
    public function prune(string $chain, int $days, bool $dryRun = false, ?Openings $openings = null): Pruning
    {
        if ($days < 1) {
            throw new InvalidAuditConfiguration('An audit log is pruned after at least 1 day.');
        }
        if ($chain === Chains::PLATFORM) {
            throw new AuditRefused('The platform chain is never pruned: it is what shows that a whole chain went missing.');
        }

        return StoreFailed::guard('pruning', fn (): Pruning => $this->run($chain, $days, $dryRun, $openings));
    }

    private function run(string $chain, int $days, bool $dryRun, ?Openings $openings): Pruning
    {
        $cutoff = Text::time($this->clock->now()->sub(new DateInterval("P{$days}D")));
        $head = $this->store->head($chain);
        $upTo = $head === null ? 0 : $this->boundary($chain, $cutoff, $head->seq);
        $count = $head === null ? 0 : max(0, $upTo - $head->prunedSeq);
        if ($dryRun || $count === 0) {
            return new Pruning($chain, $count, $upTo, $cutoff);
        }
        // What waits is older than this run, and verification would find that it waited too long.
        $this->sealer->sealAll($chain);
        if ($this->verifyFirst) {
            $report = $this->verifier->chain($chain, openings: $openings);
            if (! $report->ok) {
                return new Pruning($chain, 0, 0, $cutoff, $report->problem);
            }
        }
        $removed = 0;
        while (($batch = $this->batch($chain, $cutoff, $days)) > 0) {
            $removed += $batch;
        }

        return new Pruning($chain, $removed, $upTo, $cutoff);
    }

    /** One transaction: the entry that says what goes, then the going. */
    private function batch(string $chain, string $cutoff, int $days): int
    {
        return $this->sealer->hold($chain, function (ChainHead $head) use ($cutoff, $days): int {
            $upTo = min($this->boundary($head->chain, $cutoff, $head->seq), $head->prunedSeq + $this->limits->pruneBatch);
            $count = $upTo - $head->prunedSeq;
            if ($count < 1) {
                return 0;
            }
            $last = $this->store->page($head->chain, $upTo - 1, 1)[0];
            $this->sealer->append($head, self::PRUNED, [
                'count' => $count,
                'lastHash' => $last['hash'],
                'policy' => ['before' => $cutoff, 'days' => $days],
                'upTo' => $upTo,
            ]);
            $this->store->deleteThrough($head->chain, $upTo);
            $head->prunedSeq = $upTo;

            return $count;
        });
    }

    /** The end of the oldest run in which every entry is older than the cutoff. One newer entry stops it. */
    private function boundary(string $chain, string $cutoff, int $end): int
    {
        $first = $this->store->firstSeqFrom($chain, $cutoff);

        return $first === null ? $end : $first - 1;
    }
}
