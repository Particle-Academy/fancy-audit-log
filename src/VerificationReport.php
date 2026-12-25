<?php

declare(strict_types=1);

namespace FancyAuditLog;

use FancyHashChain\HashChain;

/** What one run found in one chain. */
final class VerificationReport
{
    public bool $ok = true;

    /** Entries that passed before the problem, or all of them. */
    public int $checked = 0;

    /** The last good entry. Keep it and its hash somewhere else to notice a whole chain put back to an older copy. */
    public int $headSeq = 0;

    public string $headHash = HashChain::GENESIS;

    public ?string $problem = null;

    public ?int $problemSeq = null;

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

    public function failed(string $problem, ?int $seq): self
    {
        [$this->ok, $this->problem, $this->problemSeq] = [false, $problem, $seq];

        return $this;
    }
}
