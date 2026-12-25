<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Events;

/** An entry was not saved and the action went on. Holds no payload. */
final readonly class EntryNotSaved
{
    public function __construct(public string $entryId, public string $event, public string $reason) {}
}
