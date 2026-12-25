<?php

declare(strict_types=1);

namespace FancyAuditLog;

use Closure;
use Throwable;

/** The whole contract of {@see Store} in arrays: for tests, and for running the verifier over rows from elsewhere. */
final class InMemoryStore implements Store
{
    /** @var array<string, ChainHead> */
    private array $heads = [];

    /** @var array<int, array<string, mixed>> by position */
    private array $inbox = [];

    private int $position = 0;

    /** @var array<string, array<string, mixed>> */
    private array $erased = [];

    /** @var list<array<string, mixed>> */
    private array $entries = [];

    /** @var list<array<string, mixed>> */
    private array $personal = [];

    /**
     * A store holding rows that were written elsewhere.
     *
     * @param  list<array<string, mixed>>  $chains
     * @param  list<array<string, mixed>>  $entries
     * @param  list<array<string, mixed>>  $personal
     */
    public static function of(array $chains, array $entries, array $personal): self
    {
        $store = new self;
        foreach ($chains as $row) {
            $store->heads[(string) $row['chain']] = new ChainHead($row['chain'], (int) $row['last_seq'], $row['last_hash'], $row['mac'], (int) $row['pruned_seq']);
        }
        $store->entries = $entries;
        $store->personal = $personal;

        return $store;
    }

    public function save(array $row): void
    {
        $this->inbox[++$this->position] = ['position' => $this->position] + $row + ['refused' => null, 'resolved_by' => null];
    }

    public function locked(string $chain, callable $work): mixed
    {
        $before = [array_map(static fn (ChainHead $h): ChainHead => clone $h, $this->heads), $this->inbox, $this->entries, $this->personal, $this->erased];
        try {
            $created = ! isset($this->heads[$chain]);

            return $work($this->heads[$chain] ??= new ChainHead($chain), $created);
        } catch (Throwable $e) {
            [$this->heads, $this->inbox, $this->entries, $this->personal, $this->erased] = $before;
            throw $e;
        }
    }

    public function saveHead(ChainHead $head): void
    {
        $this->heads[$head->chain] = $head;
    }

    public function saveVerified(string $chain, VerifiedState $state): void
    {
        if (isset($this->heads[$chain])) {
            $this->heads[$chain]->verified = $state;
        }
    }

    public function head(string $chain): ?ChainHead
    {
        return isset($this->heads[$chain]) ? clone $this->heads[$chain] : null;
    }

    public function chains(): array
    {
        $names = array_map(strval(...), array_keys($this->heads));
        sort($names, SORT_STRING);

        return $names;
    }

    public function chainsStored(): array
    {
        $names = array_values(array_unique([...array_column($this->entries, 'chain'), ...array_column($this->personal, 'chain')]));
        sort($names, SORT_STRING);

        return $names;
    }

    public function waiting(string $chain, int $limit): array
    {
        return array_slice(array_values(array_filter($this->inbox, static fn (array $r): bool => $r['chain'] === $chain && $r['refused'] === null)), 0, $limit);
    }

    public function chainsWaiting(): array
    {
        return array_values(array_unique(array_column(array_filter($this->inbox, static fn (array $r): bool => $r['refused'] === null), 'chain')));
    }

    public function waitingInfo(string $chain): array
    {
        $waiting = $this->waiting($chain, PHP_INT_MAX);

        return ['count' => count($waiting), 'oldest' => $waiting === [] ? null : min(array_column($waiting, 'saved_at'))];
    }

    public function claim(int $position): bool
    {
        $there = isset($this->inbox[$position]);
        unset($this->inbox[$position]);

        return $there;
    }

    public function findWaiting(string $chain, string $id): ?array
    {
        return array_find($this->inbox, static fn (array $r): bool => $r['chain'] === $chain && $r['id'] === $id && $r['refused'] === null);
    }

    public function inboxRow(int $position): ?array
    {
        return $this->inbox[$position] ?? null;
    }

    public function refuse(int $position, ?string $problem): bool
    {
        if (! isset($this->inbox[$position])) {
            return false;
        }
        $this->inbox[$position] = ['refused' => $problem, 'resolved_by' => null] + $this->inbox[$position];

        return true;
    }

    public function resolve(int $position, string $entryId): void
    {
        $this->inbox[$position]['resolved_by'] = $entryId;
    }

    public function refused(?string $chain, ?int $after, int $limit): array
    {
        return array_slice(array_values(array_filter($this->inbox,
            static fn (array $r): bool => $r['refused'] !== null && $r['position'] > ($after ?? PHP_INT_MIN) && ($chain === null || $r['chain'] === $chain))), 0, $limit);
    }

    public function knows(string $id): bool
    {
        return array_any($this->entries, static fn (array $e): bool => $e['id'] === $id);
    }

    public function insert(array $row, array $personal): void
    {
        foreach ($this->entries as $entry) {
            if ($entry['id'] === $row['id'] || ($entry['chain'] === $row['chain'] && $entry['seq'] === $row['seq'])) {
                throw new AuditException('An audit entry with this id or number is already there.');
            }
        }
        $this->entries[] = $row;
        foreach ($personal as $value) {
            $this->personal[] = [
                'chain' => $row['chain'], 'seq' => $row['seq'], 'entry_id' => $row['id'], 'slot' => $value->slot, 'value' => $value->value,
                'salt' => $value->salt, 'person_type' => $value->personType, 'person_id' => $value->personId, 'erased_by' => null,
            ];
        }
    }

    public function find(string $chain, string $id): ?array
    {
        return array_find($this->entries, static fn (array $e): bool => $e['chain'] === $chain && $e['id'] === $id);
    }

    public function page(string $chain, ?int $after, int $limit): array
    {
        return array_slice($this->sorted(static fn (array $e): bool => $e['chain'] === $chain && $e['seq'] > ($after ?? PHP_INT_MIN)), 0, $limit);
    }

    public function pageOf(string $chain, string $event, int $after, int $limit): array
    {
        return array_slice($this->sorted(static fn (array $e): bool => $e['chain'] === $chain && $e['event'] === $event && $e['seq'] > $after), 0, $limit);
    }

    public function entriesAt(string $chain, array $seqs): array
    {
        return $this->sorted(static fn (array $e): bool => $e['chain'] === $chain && in_array($e['seq'], $seqs, true));
    }

    public function lastSeq(string $chain): int
    {
        return max([0, ...array_column($this->page($chain, 0, PHP_INT_MAX), 'seq')]);
    }

    public function newest(string $chain, string $event, int $upTo): ?array
    {
        $found = $this->sorted(static fn (array $e): bool => $e['chain'] === $chain && $e['event'] === $event && $e['seq'] <= $upTo);

        return $found === [] ? null : $found[array_key_last($found)];
    }

    public function firstSeqFrom(string $chain, string $cutoff): ?int
    {
        return $this->sorted(static fn (array $e): bool => $e['chain'] === $chain && $e['at'] >= $cutoff)[0]['seq'] ?? null;
    }

    public function personal(string $chain, int $from, int $to): array
    {
        return array_values(array_filter($this->personal, static fn (array $p): bool => $p['chain'] === $chain && $p['seq'] >= $from && $p['seq'] <= $to));
    }

    public function personalAt(string $chain, array $seqs): array
    {
        return array_values(array_filter($this->personal, static fn (array $p): bool => $p['chain'] === $chain && in_array($p['seq'], $seqs, true)));
    }

    public function strayPersonal(string $chain, int $low, int $high): ?int
    {
        $seqs = array_column($this->page($chain, 0, PHP_INT_MAX), 'seq');
        $stray = array_filter(array_column(array_filter($this->personal, static fn (array $p): bool => $p['chain'] === $chain), 'seq'),
            static fn (int $seq): bool => ($seq <= $low || $seq > $high) && ! in_array($seq, $seqs, true));

        return $stray === [] ? null : min($stray);
    }

    public function hasPersonType(string $type): bool
    {
        return array_any($this->personal, static fn (array $p): bool => $p['person_type'] === $type);
    }

    public function chainsOf(string $type, string $id): array
    {
        $chains = array_values(array_unique(array_column(array_filter($this->personal, self::ofPerson($type, $id)), 'chain')));
        sort($chains, SORT_STRING);

        return $chains;
    }

    public function valuesOf(string $chain, string $type, string $id, ?int $after, int $limit, ?int $only = null): array
    {
        $mine = self::ofPerson($type, $id);
        $values = array_map(static fn (array $p): array => ['seq' => $p['seq'], 'slot' => $p['slot']],
            array_values(array_filter($this->personal, static fn (array $p): bool => $p['chain'] === $chain && $mine($p)
                && $p['seq'] > ($after ?? PHP_INT_MIN) && ($only === null || $p['seq'] === $only))));
        usort($values, static fn (array $a, array $b): int => [$a['seq'], $a['slot']] <=> [$b['seq'], $b['slot']]);

        return array_slice($values, 0, $limit);
    }

    public function seqsOf(string $chain, string $type, string $id, ?int $after, int $limit): array
    {
        return array_slice(array_values(array_unique(array_column($this->valuesOf($chain, $type, $id, $after, PHP_INT_MAX), 'seq'))), 0, $limit);
    }

    public function countOf(string $type, string $id): int
    {
        return count(array_filter($this->personal, self::ofPerson($type, $id)));
    }

    public function rememberErased(array $row): void
    {
        $this->erased[$row['who']] = $row;
    }

    public function erased(array $who): array
    {
        return array_values(array_intersect_key($this->erased, array_flip($who)));
    }

    /** There are no transactions here that a caller could have open. */
    public function whenCommitted(Closure $work): bool
    {
        return false;
    }

    public function clear(string $chain, array $values, string $erasedBy, ?string $pseudonym): int
    {
        $cleared = 0;
        foreach ($this->personal as &$row) {
            if ($row['chain'] === $chain && in_array(['seq' => $row['seq'], 'slot' => $row['slot']], $values, true)) {
                $row = ['value' => null, 'salt' => null, 'person_type' => PersonalValue::ERASED, 'person_id' => $pseudonym, 'erased_by' => $erasedBy] + $row;
                $cleared++;
            }
        }

        return $cleared;
    }

    public function deleteThrough(string $chain, int $seq): void
    {
        $keep = static fn (array $row): bool => $row['chain'] !== $chain || $row['seq'] > $seq;
        $this->entries = array_values(array_filter($this->entries, $keep));
        $this->personal = array_values(array_filter($this->personal, $keep));
    }

    public function search(Criteria $criteria, int $limit): array
    {
        $c = $criteria;
        $found = array_filter($this->entries, fn (array $e): bool => ($c->chain === null || $e['chain'] === $c->chain)
            && ($c->event === null || $e['event'] === $c->event)
            && ($c->act === null || $e['act'] === $c->act)
            && ($c->outcome === null || $e['outcome'] === $c->outcome)
            && ($c->actorKind === null || $e['actor_kind'] === $c->actorKind)
            && ($c->actorId === null || $e['actor_id'] === $c->actorId)
            && ($c->actorPerson === null || $this->holds($e, PersonalValue::ACTOR, $c->actorPerson))
            && ($c->subject === null || ($e['subject_type'] === $c->subject[0]
                && ($c->subject[1] === null || $e['subject_id'] === $c->subject[1])) || ($c->subject[1] !== null && $this->holds($e, PersonalValue::SUBJECT, $c->subject)))
            && ($c->from === null || $e['at'] >= $c->from)
            && ($c->until === null || $e['at'] < $c->until)
            && ($c->beforeSeq === null || $e['seq'] < $c->beforeSeq)
            && ($c->beforeAt === null || [$e['at'], $e['id']] < $c->beforeAt));
        usort($found, static fn (array $a, array $b): int => $c->chain === null
            ? [$b['at'], $b['id']] <=> [$a['at'], $a['id']]
            : $b['seq'] <=> $a['seq']);

        return array_slice($found, 0, $limit);
    }

    public function correctionCounts(array $ids): array
    {
        $counts = [];
        foreach ($this->entries as $e) {
            if ($e['corrects'] !== null && in_array($e['corrects'], $ids, true)) {
                $counts[$e['chain']."\n".$e['corrects']] ??= ['chain' => $e['chain'], 'corrects' => $e['corrects'], 'count' => 0];
                $counts[$e['chain']."\n".$e['corrects']]['count']++;
            }
        }

        return array_values($counts);
    }

    public function correctionsOf(string $chain, string $id, int $limit): array
    {
        return array_slice(array_column($this->sorted(static fn (array $e): bool => $e['chain'] === $chain && $e['corrects'] === $id), 'id'), -$limit);
    }

    /**
     * @param  array<string, mixed>  $entry
     * @param  array{string, string|null}  $person
     */
    private function holds(array $entry, string $slot, array $person): bool
    {
        return array_any($this->personal, static fn (array $p): bool => $p['chain'] === $entry['chain'] && $p['seq'] === $entry['seq'] && $p['slot'] === $slot
            && [$p['person_type'], $p['person_id']] === $person);
    }

    /** @return callable(array<string, mixed>): bool */
    private static function ofPerson(string $type, string $id): callable
    {
        return static fn (array $p): bool => $p['person_type'] === $type && $p['person_id'] === $id;
    }

    /**
     * @param  callable(array<string, mixed>): bool  $wanted
     * @return list<array<string, mixed>>
     */
    private function sorted(callable $wanted): array
    {
        $found = array_values(array_filter($this->entries, $wanted));
        usort($found, static fn (array $a, array $b): int => $a['seq'] <=> $b['seq']);

        return $found;
    }
}
