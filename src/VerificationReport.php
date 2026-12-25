<?php

declare(strict_types=1);

namespace FancyAuditLog;

use FancyHashChain\HashChain;

/** What one run found in one chain. */
final class VerificationReport
{
    public bool $ok = true;

    /** Entries that passed before the first problem in the chain, or all of them. */
    public int $checked = 0;

    /** The last good entry before that. Keep it and its hash somewhere else to notice a whole chain put back to an older copy. */
    public int $headSeq = 0;

    public string $headHash = HashChain::GENESIS;

    public ?string $problem = null;

    public ?int $problemSeq = null;

    /** @var list<array{problem: string, seq: int|null}> all that was found, the worst first. `problem` is the first of them */
    public array $problems = [];

    /** False when the run continued from the last good position and did not recheck older entries. */
    public bool $full = true;

    /** Values that are gone, each covered by an erasure entry. */
    public int $erased = 0;

    /** Entries sealed at an earlier clock time than the one before. A note, not a problem. */
    public int $clockWentBack = 0;

    /** @var list<int> inbox rows that were refused and that no operator has dealt with */
    public array $refused = [];

    public function __construct(
        public readonly string $chain,
        /** Entries saved but not yet part of the chain, so not protected by it. */
        public readonly int $waiting = 0,
        public readonly ?string $oldestWaiting = null,
    ) {}

    /** Adds a problem. The verdict is the worst one, and of two equally bad ones the first that was found. */
    public function failed(string $problem, ?int $seq): self
    {
        $this->problems[] = ['problem' => $problem, 'seq' => $seq];
        // Stable, so what was found first stays first.
        usort($this->problems, static fn (array $a, array $b): int => Verifier::seriousness($b['problem']) <=> Verifier::seriousness($a['problem']));
        [$this->ok, $this->problem, $this->problemSeq] = [false, $this->problems[0]['problem'], $this->problems[0]['seq']];

        return $this;
    }

    /** What was found means nothing after all. */
    public function forget(): void
    {
        [$this->ok, $this->problem, $this->problemSeq, $this->problems] = [true, null, null, []];
    }

    /** Whether nothing is wrong with the chain itself: at most with what still waits beside it. */
    public function chainIsGood(): bool
    {
        return ! array_any($this->problems, static fn (array $p): bool => ! in_array($p['problem'], Verifier::WAITING, true));
    }
}
