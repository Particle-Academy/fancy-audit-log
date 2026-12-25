<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** How often the platform chain says each chain was opened. Once is right; never and twice both mean a chain was deleted. */
final class Openings
{
    /** @var array<string, int> by chain */
    private array $times = [];

    private ?int $read = null;

    private function __construct(private readonly Store $store, private readonly int $page) {}

    public static function read(Store $store, int $page): self
    {
        $openings = new self($store, $page);
        $openings->catchUp();

        return $openings;
    }

    /** Reads what was added since. A chain that began in the meantime is not one that nobody opened. */
    public function catchUp(): void
    {
        $start = $this->read;
        foreach (Pages::each(fn (?int $after): array => $this->store->page(Chains::PLATFORM, $after ?? $start, $this->page), 'seq', quiet: true) as $row) {
            $this->read = max($this->read ?? (int) $row['seq'], (int) $row['seq']);
            // Read from the body, which the walk of the platform chain checks. Damaged text is reported there.
            $body = json_decode((string) $row['body']);
            if (($body->event ?? null) === Sealer::CHAIN_OPENED && is_string($body->payload->chain ?? null)) {
                $this->times[$body->payload->chain] = ($this->times[$body->payload->chain] ?? 0) + 1;
            }
        }
    }

    /** @return list<string> */
    public function chains(): array
    {
        return array_map(strval(...), array_keys($this->times));
    }

    public function of(string $chain): int
    {
        return $this->times[$chain] ?? 0;
    }
}
