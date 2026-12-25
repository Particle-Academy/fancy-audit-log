<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** What an erasure cleared. */
final readonly class Erasure
{
    public function __construct(public int $values, public int $entries) {}
}
