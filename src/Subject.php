<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** What it was done to: a type and an id. When the type is one of the app's person types, the id is kept outside the chain. */
final readonly class Subject
{
    private function __construct(
        public string $type,
        public ?string $id,
        /** @internal known to name a person, whatever its type */
        public bool $isPerson = false,
    ) {}

    public static function of(string $type, #[\SensitiveParameter] string|int $id): self
    {
        return new self($type, (string) $id);
    }

    /** @internal */
    public static function person(string $type, #[\SensitiveParameter] string|int $id): self
    {
        return new self($type, (string) $id, true);
    }

    /** @internal a subject whose id was erased, for a correction of its entry */
    public static function erased(string $type): self
    {
        return new self($type, null);
    }
}
