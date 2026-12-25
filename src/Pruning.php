<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** What a pruning removed, or would remove. */
final readonly class Pruning
{
    public function __construct(
        public string $chain,
        public int $count,
        public int $upTo,
        public string $before,
        /** Why nothing was removed: the chain failed verification. */
        public ?string $problem = null,
    ) {}
}
