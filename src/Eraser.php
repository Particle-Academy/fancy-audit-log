<?php

declare(strict_types=1);

namespace FancyAuditLog;

use DateTimeImmutable;
use Throwable;

/**
 * Clears one person's values and their salts from every chain, and adds an
 * entry to each that says which values went. It never names the person.
 *
 * Chain by chain and batch by batch, each in a transaction of its own: what was
 * cleared stays cleared when something later fails, and then it throws.
 */
final class Eraser
{
    public const ERASED = 'audit_log.personal_erased';

    private readonly ErasedPeople $people;

    public function __construct(
        private readonly Store $store,
        private readonly Sealer $sealer,
        private readonly HeadKeys $keys,
        private readonly EntryBuilder $builder,
        private readonly Clock $clock,
        private readonly Limits $limits,
        /** Whether erased values stay filed under a pseudonym, so the log still shows that one person did several things. */
        private readonly bool $keepPseudonym = true,
    ) {
        $this->people = new ErasedPeople($store, $keys);
    }

    /**
     * Safe to repeat.
     *
     * @param  string|null  $pseudonym  the app's own; one is derived from the application key when null
     *
     * @throws ErasureIncomplete when any chain could not be cleared
     */
    public function erase(string $personType, #[\SensitiveParameter] string $personId, ?string $pseudonym = null, ?string $requestId = null): Erasure
    {
        $pseudonym = $this->keepPseudonym ? ($pseudonym ?? $this->keys->pseudonym($personType, $personId)) : null;
        $requestId = $requestId === null ? null : $this->builder->line($requestId);
        $at = $this->clock->now();
        // Inside a transaction nobody else can see the list yet, and an entry sealed meanwhile would keep its values.
        $this->store->whenCommitted(fn () => $this->pass($personType, $personId, $pseudonym, $requestId, $at));

        return $this->pass($personType, $personId, $pseudonym, $requestId, $at);
    }

    private function pass(string $type, #[\SensitiveParameter] string $id, ?string $pseudonym, ?string $requestId, DateTimeImmutable $at): Erasure
    {
        [$values, $entries, $failed] = [0, 0, []];
        $try = static function (string $chain, callable $work) use (&$failed): void {
            try {
                $work();
            } catch (AuditException $e) {
                $failed[$chain] = $e->getMessage();
            } catch (Throwable $e) {
                $failed[$chain] = 'Clearing it failed: '.AuditWriteFailed::describe($e).'.';
            }
        };

        // On the list first. From here on, whoever seals an entry of theirs from before now also clears it.
        StoreFailed::guard('noting an erasure', fn () => $this->people->remember($type, $id, $at, $pseudonym));
        // A waiting entry holds its values where they cannot be searched. Another process may be sealing it this very
        // moment: asking for the chain waits for that, and only then is the list of this person's chains read.
        foreach (StoreFailed::guard('looking for waiting entries', fn () => $this->store->chainsWaiting()) as $chain) {
            $try($chain, fn () => $this->sealer->sealAll($chain, [$type, $id]));
        }
        foreach (StoreFailed::guard('looking for a person', fn () => $this->store->chainsOf($type, $id)) as $chain) {
            $try($chain, function () use ($chain, $type, $id, $pseudonym, $requestId, &$values, &$entries): void {
                $last = null;
                do {
                    $found = $this->sealer->hold($chain, function (ChainHead $head) use ($type, $id, $pseudonym, $requestId): array {
                        $found = $this->store->valuesOf($head->chain, $type, $id, $this->limits->eraseBatch);
                        if ($found !== []) {
                            $this->sealer->clear($head, $found, $pseudonym, $requestId);
                        }

                        return $found;
                    });
                    $seqs = array_unique(array_column($found, 'seq'));
                    $values += count($found);
                    // A batch may end in the middle of an entry.
                    $entries += count($seqs) - ($seqs !== [] && $seqs[0] === $last ? 1 : 0);
                    $last = $seqs === [] ? null : end($seqs);
                } while (count($found) === $this->limits->eraseBatch);
            });
        }
        foreach (StoreFailed::guard('looking for refused entries', fn () => $this->store->refused(null, 0, $this->limits->eraseBatch)) as $row) {
            // Nobody can say whose values it holds, so nobody can say that this person's are gone.
            $chain = (string) $row['chain'];
            $failed[$chain] = trim(($failed[$chain] ?? '')." Inbox row {$row['position']} was refused and may name this person. Look at it, then run audit-log:resolve {$row['position']} --delete.");
        }

        $done = new Erasure($values, $entries, $failed);

        return $done->complete() ? $done : throw new ErasureIncomplete($done);
    }

    /** What an erasure entry says about the pseudonym: enough to notice another one in its place, and not the pseudonym itself. */
    public static function filedUnder(string $entryId, ?string $pseudonym): ?string
    {
        return $pseudonym === null ? null : hash('sha256', $entryId."\n".$pseudonym);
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
