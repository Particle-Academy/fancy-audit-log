<?php

declare(strict_types=1);

namespace FancyCompliance\DataRights;

final readonly class SubjectKeys
{
    /** @param array<string, mixed> $keys */
    private function __construct(private array $keys) {}

    /** @param array<string, mixed> $keys */
    public static function of(array $keys): self
    {
        return new self($keys);
    }

    public function get(string $name): mixed
    {
        return $this->keys[$name] ?? null;
    }
}
