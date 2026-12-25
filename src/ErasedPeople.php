<?php

declare(strict_types=1);

namespace FancyAuditLog;

use DateTimeImmutable;

/**
 * Who was erased, and when, as keyed hashes that name nobody. An entry that was
 * still uncommitted during an erasure is sealed after it; this is how the
 * sealer knows to clear it.
 */
final readonly class ErasedPeople
{
    public function __construct(private Store $store, private HeadKeys $keys) {}

    public function remember(string $type, #[\SensitiveParameter] string $id, DateTimeImmutable $at, ?string $pseudonym): void
    {
        $row = ['who' => $this->keys->erased($type, $id)[0], 'erased_at' => Text::time($at), 'pseudonym' => $pseudonym];
        $this->store->rememberErased($row + ['mac' => $this->keys->erasedRow($row)]);
    }

    /**
     * Which of these people were erased, each with the time and the pseudonym.
     *
     * @param  array<string, array{string, string}>  $people  type and id, by any key
     * @return array<string, array{at: string, pseudonym: string|null}> by the same keys
     */
    public function among(#[\SensitiveParameter] array $people): array
    {
        $names = [];
        foreach ($people as $key => [$type, $id]) {
            foreach ($this->keys->erased($type, $id) as $who) {
                $names[$who] = $key;
            }
        }
        $found = [];
        foreach ($names === [] ? [] : $this->store->erased(array_map(strval(...), array_keys($names))) as $row) {
            // A row this package did not write is no reason to destroy anything.
            if ($this->keys->erasedRowIsValid($row)) {
                $key = $names[$row['who']];
                if (! isset($found[$key]) || $found[$key]['at'] < $row['erased_at']) {
                    $found[$key] = ['at' => (string) $row['erased_at'], 'pseudonym' => $row['pseudonym']];
                }
            }
        }

        return $found;
    }
}
