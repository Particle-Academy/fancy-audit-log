<?php

declare(strict_types=1);

namespace FancyAuditLog;

use JsonSerializable;

/** One page of entries, ready for a viewer. */
final readonly class AuditPage implements JsonSerializable
{
    /** @param list<array<string, mixed>> $entries */
    public function __construct(public array $entries, public ?string $nextCursor) {}

    /** @return array{entries: list<array<string, mixed>>, nextCursor: string|null, hasMore: bool} */
    public function jsonSerialize(): array
    {
        return ['entries' => $this->entries, 'nextCursor' => $this->nextCursor, 'hasMore' => $this->nextCursor !== null];
    }
}
