<?php

declare(strict_types=1);

namespace FancyAuditLog;

use DateTimeImmutable;
use DateTimeZone;

/** The real clock, in UTC. The log proves order, not that this clock was right. */
final class SystemClock implements Clock
{
    public function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }
}
