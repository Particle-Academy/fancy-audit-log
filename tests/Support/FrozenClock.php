<?php

declare(strict_types=1);

namespace FancyAuditLog\Tests\Support;

use DateTimeImmutable;
use DateTimeZone;
use FancyAuditLog\Clock;

final class FrozenClock implements Clock
{
    private DateTimeImmutable $now;

    public function __construct(string $at = '2026-12-24 12:00:00')
    {
        $this->now = new DateTimeImmutable($at, new DateTimeZone('UTC'));
    }

    public function now(): DateTimeImmutable
    {
        return $this->now;
    }

    public function move(string $by): void
    {
        $this->now = $this->now->modify($by);
    }
}
