<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** Every value that the erasure entries of one chain say is gone. One that is there all the same was put back. */
final readonly class Erasures
{
    /** @param array<string, list<array{int, int}>> $ranges by kind of value; sorted, and none overlapping */
    private function __construct(private array $ranges) {}

    /** The entries themselves are checked by the walk of the chain, so what is odd here is only left out. */
    public static function read(Store $store, string $chain, int $after, int $upTo, int $page): self
    {
        $ranges = [];
        foreach (Pages::each(static fn (?int $last): array => $store->pageOf($chain, Eraser::ERASED, $last ?? $after, $page), 'seq', quiet: true) as $row) {
            if ((int) $row['seq'] > $upTo) {
                break;
            }
            $body = Entry::known((string) $row['body']);
            if ($body === null || $body->act !== Act::Maintenance->value) {
                continue;
            }
            foreach ((array) ($body->payload->seqs ?? []) as $kind => $seqs) {
                foreach (is_string($seqs) ? Eraser::ranges($seqs) : [] as [$from, $to]) {
                    // It says nothing about what came after it.
                    if ($from < $body->seq) {
                        $ranges[$kind][] = [$from, min($to, $body->seq - 1)];
                    }
                }
            }
        }

        return new self(array_map(static function (array $of): array {
            sort($of);
            $merged = [];
            foreach ($of as [$from, $to]) {
                $last = array_key_last($merged);
                if ($last !== null && $from <= $merged[$last][1] + 1) {
                    $merged[$last][1] = max($merged[$last][1], $to);
                } else {
                    $merged[] = [$from, $to];
                }
            }

            return $merged;
        }, $ranges));
    }

    public function cover(string $kind, int $seq): bool
    {
        $of = $this->ranges[$kind] ?? [];
        for ([$low, $high] = [0, count($of) - 1]; $low <= $high;) {
            $middle = intdiv($low + $high, 2);
            if ($seq < $of[$middle][0]) {
                $high = $middle - 1;
            } elseif ($seq > $of[$middle][1]) {
                $low = $middle + 1;
            } else {
                return true;
            }
        }

        return false;
    }
}
