<?php

declare(strict_types=1);

namespace FancyCompliance\DataRights;

final class ErasurePlan
{
    /** @var array<string, int> */
    private array $anonymised = [];

    /** @var list<array{table: string, rows: int, reason: string, rekeyed: bool}> */
    private array $retained = [];

    public function __construct(private readonly string $pseudonym) {}

    public function pseudonym(): string
    {
        return $this->pseudonym;
    }

    public function anonymise(string $table, int $rows): self
    {
        $this->anonymised[$table] = ($this->anonymised[$table] ?? 0) + $rows;

        return $this;
    }

    public function retain(string $table, int $rows, string $reason, bool $rekeyed = false): self
    {
        $this->retained[] = ['table' => $table, 'rows' => $rows, 'reason' => $reason, 'rekeyed' => $rekeyed];

        return $this;
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return ['anonymised' => $this->anonymised, 'retained' => $this->retained];
    }
}
