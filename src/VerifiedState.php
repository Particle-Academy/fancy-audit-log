<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** What the last verification of a chain found, kept with the chain and protected by the same key as its end. */
final readonly class VerifiedState
{
    public function __construct(
        /** The last entry known to be good. */
        public int $seq,
        public string $hash,
        /** When a run last ended, good or bad. */
        public string $at,
        /** When every remaining entry was last checked and good. */
        public ?string $fullAt,
        public ?string $problem = null,
        public ?int $problemSeq = null,
        public string $mac = '',
    ) {}

    public function withMac(string $mac): self
    {
        return new self($this->seq, $this->hash, $this->at, $this->fullAt, $this->problem, $this->problemSeq, $mac);
    }
}
