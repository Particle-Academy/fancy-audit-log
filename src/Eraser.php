<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * Clears one person's values and their salts from every chain, and adds an
 * entry to each that says which values went. It never names the person.
 */
final class Eraser
{
    public const ERASED = 'audit_log.personal_erased';

    public function __construct(
        private readonly Store $store,
        private readonly Sealer $sealer,
        private readonly HeadKeys $keys,
        private readonly Limits $limits,
        /** Whether erased values stay filed under a pseudonym, so the log still shows that one person did several things. */
        private readonly bool $keepPseudonym = true,
    ) {}

    /** @param string|null $pseudonym the app's own; one is derived from the application key when null */
    public function erase(string $personType, string $personId, ?string $pseudonym = null, ?string $requestId = null): Erasure
    {
        $pseudonym = $this->keepPseudonym ? ($pseudonym ?? $this->keys->pseudonym($personType, $personId)) : null;
        // A waiting entry holds its values where they cannot be searched, so every one of them is sealed first.
        foreach ($this->store->chainsWaiting() as $chain) {
            $this->sealer->sealAll($chain);
        }
        $values = 0;
        $entries = 0;
        foreach ($this->store->chainsOf($personType, $personId) as $chain) {
            $this->sealer->hold($chain, function (ChainHead $head) use ($personType, $personId, $pseudonym, $requestId, &$values, &$entries): void {
                $this->sealer->sealWaiting($head);
                $found = $this->store->valuesOf($head->chain, $personType, $personId);
                foreach (array_chunk($found, $this->limits->eraseBatch) as $part) {
                    $id = $this->sealer->append($head, self::ERASED, [
                        'request' => $requestId,
                        'seqs' => self::covered($part),
                        'values' => count($part),
                    ]);
                    $this->store->clear($head->chain, $part, $id, $pseudonym);
                }
                $values += count($found);
                $entries += count(array_unique(array_column($found, 'seq')));
            });
        }

        return new Erasure($values, $entries);
    }

    /**
     * The numbers of the entries, per kind of value, as short ranges. Per kind,
     * so that clearing another value of the same entry is not covered by it.
     *
     * @param  list<array{seq: int, slot: string}>  $values
     * @return array<string, string>
     */
    public static function covered(array $values): array
    {
        $groups = [];
        foreach ($values as $value) {
            $groups[PersonalValue::group($value['slot'])][$value['seq']] = $value['seq'];
        }

        return array_map(static function (array $seqs): string {
            sort($seqs);
            $ranges = [];
            foreach ($seqs as $seq) {
                $last = array_key_last($ranges);
                if ($last !== null && $ranges[$last][1] === $seq - 1) {
                    $ranges[$last][1] = $seq;
                } else {
                    $ranges[] = [$seq, $seq];
                }
            }

            return implode(',', array_map(static fn (array $r): string => $r[0] === $r[1] ? (string) $r[0] : "{$r[0]}-{$r[1]}", $ranges));
        }, $groups);
    }

    public static function covers(?string $ranges, int $seq): bool
    {
        foreach (explode(',', $ranges ?? '') as $range) {
            [$from, $to] = [...explode('-', $range), $range];
            if ($range !== '' && $seq >= (int) $from && $seq <= (int) $to) {
                return true;
            }
        }

        return false;
    }
}
