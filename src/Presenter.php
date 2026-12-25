<?php

declare(strict_types=1);

namespace FancyAuditLog;

use stdClass;

/**
 * Turns stored rows into what a viewer gets: the body itself, with the
 * personal values that still exist filled in, plus `hash`, `correctedBy` (the
 * newest ones), `correctionCount`, `correctsPruned`, `erased`, `missing` and `damaged`.
 *
 * Nothing shown comes from a search column. No text is escaped or cleaned
 * here: a viewer must treat all of it as untrusted and show hidden characters.
 */
final class Presenter
{
    public function __construct(private readonly Store $store, private readonly int $corrections = Limits::DEFAULTS['corrections']) {}

    /**
     * @param  list<array<string, mixed>>  $rows
     * @param  array{string, string}|null  $only  fill in the values of this person alone, for their own export
     * @return list<array<string, mixed>>
     */
    public function present(array $rows, ?array $only = null): array
    {
        if ($rows === []) {
            return [];
        }
        $corrections = [];
        foreach ($this->store->correctionCounts(array_map(strval(...), array_column($rows, 'id'))) as $c) {
            $corrections[$c['chain']][$c['corrects']] = [$c['count'], $this->store->correctionsOf($c['chain'], $c['corrects'], $this->corrections)];
        }
        $personal = $this->personalOf($rows);

        return array_map(function (array $row) use ($corrections, $personal, $only): array {
            $body = Entry::known((string) $row['body']);
            if ($body === null) {
                // Changed in the database. One such row must not take the page down with it.
                return ['id' => $row['id'], 'chain' => $row['chain'], 'seq' => (int) $row['seq'], 'hash' => $row['hash'], 'damaged' => true];
            }
            $view = [];
            [$view['correctionCount'], $view['correctedBy']] = $corrections[$row['chain']][$row['id']] ?? [0, []];
            $view['correctsPruned'] = $body->corrects !== null && $this->store->find((string) $row['chain'], $body->corrects) === null;
            $view['erased'] = $view['missing'] = [];
            foreach (array_keys(Entry::digests($body)) as $slot) {
                $value = $personal[$row['chain']][(int) $row['seq']][$slot] ?? null;
                if (($value['value'] ?? null) === null) {
                    // Gone with an erasure entry behind it, or just gone. A viewer must not show either as blank.
                    $view[($value['erased_by'] ?? null) !== null ? 'erased' : 'missing'][] = $slot;
                } elseif ($only === null || $only === [$value['person_type'], $value['person_id']]) {
                    self::fill($body, (string) $slot, json_decode((string) $value['value']));
                }
            }

            return [...(array) $body, 'hash' => $row['hash'], ...$view, 'damaged' => false];
        }, $rows);
    }

    /**
     * @param  list<array<string, mixed>>  $rows
     * @return array<string, array<int, array<string, array<string, mixed>>>>
     */
    private function personalOf(array $rows): array
    {
        $seqs = [];
        foreach ($rows as $row) {
            $seqs[(string) $row['chain']][] = (int) $row['seq'];
        }
        $found = [];
        foreach ($seqs as $chain => $of) {
            foreach ($this->store->personalAt((string) $chain, $of) as $value) {
                $found[$chain][(int) $value['seq']][(string) $value['slot']] = $value;
            }
        }

        return $found;
    }

    private static function fill(stdClass $body, string $slot, mixed $value): void
    {
        match ($slot) {
            PersonalValue::IP => $body->network->ip->value = $value,
            PersonalValue::USER_AGENT => $body->network->userAgent->value = $value,
            PersonalValue::SUBJECT => $body->subject->id = $value->id,
            PersonalValue::ACTOR, PersonalValue::ON_BEHALF_OF => [$body->{$slot}->id, $body->{$slot}->name, $body->{$slot}->type] = [$value->id, $value->name, $value->type],
            default => $body->payload = self::put($body->payload, '', substr($slot, strlen(PersonalValue::PAYLOAD)), $value),
        };
    }

    /** Puts a value back at its path, by walking the payload and naming each place as the redactor did. */
    private static function put(mixed $container, string $path, string $target, mixed $value): mixed
    {
        if (! is_array($container) && ! $container instanceof stdClass) {
            return $container;
        }
        $out = [];
        foreach ((array) $container as $key => $item) {
            $here = Redactor::path($path, (string) $key);
            $out[$key] = $here === $target ? $value : (str_starts_with($target, $here.'.') ? self::put($item, $here, $target, $value) : $item);
        }

        return is_array($container) ? $out : (object) $out;
    }
}
