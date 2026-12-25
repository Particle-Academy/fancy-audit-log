<?php

declare(strict_types=1);

namespace FancyAuditLog;

use DateTimeImmutable;

interface Clock
{
    /** Now, in UTC. */
    public function now(): DateTimeImmutable;
}
