<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** How often the platform chain says each chain was opened. Once is right; never and twice both mean a chain was deleted. */
final readonly class Openings
{
    /** @param array<string, int> $times by chain */
    private function __construct(private array $times) {}

    public static function read(Store $store, int $page): self
    {
        $times = [];
        for ($after = 0; $rows = $store->page(Chains::PLATFORM, $after, $page); $after = (int) $rows[array_key_last($rows)]['seq']) {
            foreach ($rows as $row) {
                // Read from the body, which the walk of the platform chain checks. Damaged text is reported there.
                $body = json_decode((string) $row['body']);
                if (($body->event ?? null) === Sealer::CHAIN_OPENED && is_string($body->payload->chain ?? null)) {
                    $times[$body->payload->chain] = ($times[$body->payload->chain] ?? 0) + 1;
                }
            }
        }

        return new self($times);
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
