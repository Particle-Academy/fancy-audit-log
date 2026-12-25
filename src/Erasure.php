<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** What an erasure cleared. One that failed anywhere is only ever seen inside {@see ErasureIncomplete}. */
final readonly class Erasure
{
    public function __construct(
        public int $values,
        public int $entries,
        /** @var array<string, string> the reason, for each chain that could not be cleared */
        public array $failed = [],
    ) {}

    public function complete(): bool
    {
        return $this->failed === [];
    }
}
