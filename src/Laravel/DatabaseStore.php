<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use Closure;
use FancyAuditLog\AuditException;
use FancyAuditLog\ChainHead;
use FancyAuditLog\Criteria;
use FancyAuditLog\Draft;
use FancyAuditLog\Limits;
use FancyAuditLog\PersonalValue;
use FancyAuditLog\Store;
use FancyAuditLog\VerifiedState;
use FancyHashChain\HashChain;
use Illuminate\Database\ConcurrencyErrorDetector;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\UniqueConstraintViolationException;
use Throwable;

/** The four tables, on SQLite, MySQL and PostgreSQL. */
final class DatabaseStore implements Store
{
    private const CHAINS = 'audit_log_chains';

    private const INBOX = 'audit_log_inbox';

    private const ENTRIES = 'audit_log_entries';

    private const PERSONAL = 'audit_log_personal';

    /** @param Closure(): Connection $connection asked for each time, because a host may purge and reconnect */
    public function __construct(private readonly Closure $connection, private readonly Limits $limits) {}

    public function connection(): Connection
    {
        return ($this->connection)();
    }

    public function save(Draft $draft): void
    {
        $db = $this->connection();
        $insert = fn () => $this->table(self::INBOX)->insert($draft->toRow());
        // Inside a transaction a savepoint goes round it: on PostgreSQL a failed insert would otherwise
        // end the app's own transaction, and an app that chose `report` was promised its action goes on.
        $db->transactionLevel() > 0 ? $db->transaction($insert) : $insert();
    }

    public function locked(string $chain, callable $work): mixed
    {
        $db = $this->connection();
        for ($try = 1; ; $try++) {
            try {
                return $db->transaction(function () use ($chain, $work): mixed {
                    // The write comes before any read. SQLite then waits its turn instead of failing when a read
                    // turns into a write, MySQL reads what is newest, and PostgreSQL holds the row.
                    $created = false;
                    if ($this->takeTurn($chain) === 0) {
                        $created = $this->table(self::CHAINS)->insertOrIgnore([
                            'chain' => $chain, 'last_seq' => 0, 'last_hash' => HashChain::GENESIS, 'mac' => '', 'pruned_seq' => 0,
                        ]) > 0;
                        $this->takeTurn($chain);
                    }
                    $row = $this->table(self::CHAINS)->where('chain', $chain)->lockForUpdate()->first()
                        ?? throw new AuditException('The audit chain row went away while it was held.');

                    return $work(self::headOf($row), $created);
                });
            } catch (Throwable $e) {
                // Inside another transaction there is nothing left to retry in.
                if ($try > $this->limits->sealRetries || $db->transactionLevel() > 0 || ! $this->canRetry($e)) {
                    throw $e;
                }
                usleep($this->limits->sealRetryWaitMs * 1000 * $try);
            }
        }
    }

    public function saveHead(ChainHead $head): void
    {
        $this->table(self::CHAINS)->where('chain', $head->chain)->update([
            'last_seq' => $head->seq, 'last_hash' => $head->hash, 'mac' => $head->mac, 'pruned_seq' => $head->prunedSeq,
        ]);
    }

    public function saveVerified(string $chain, VerifiedState $state): void
    {
        $this->table(self::CHAINS)->where('chain', $chain)->update([
            'verified_seq' => $state->seq, 'verified_hash' => $state->hash, 'verified_at' => $state->at, 'verified_full_at' => $state->fullAt,
            'verified_problem' => $state->problem, 'verified_problem_seq' => $state->problemSeq, 'verified_mac' => $state->mac,
        ]);
    }

    public function head(string $chain): ?ChainHead
    {
        $row = $this->table(self::CHAINS)->where('chain', $chain)->first();

        return $row === null ? null : self::headOf($row);
    }

    public function chains(): array
    {
        return self::sorted($this->table(self::CHAINS)->pluck('chain')->all());
    }

    public function waiting(string $chain, int $limit): array
    {
        return $this->table(self::INBOX)->where('chain', $chain)->orderBy('position')->limit($limit)->get()
            ->map(static fn (object $row): Draft => Draft::fromRow((array) $row))->all();
    }

    public function chainsWaiting(): array
    {
        return self::sorted($this->table(self::INBOX)->distinct()->pluck('chain')->all());
    }

    public function waitingInfo(string $chain): array
    {
        $row = $this->table(self::INBOX)->where('chain', $chain)->selectRaw('count(*) as waiting, min(saved_at) as oldest')->first();

        return ['count' => (int) $row->waiting, 'oldest' => $row->oldest];
    }

    public function claim(Draft $draft): bool
    {
        return $this->table(self::INBOX)->where('id', $draft->id)->delete() === 1;
    }

    public function findWaiting(string $chain, string $id): ?Draft
    {
        $row = $this->table(self::INBOX)->where('chain', $chain)->where('id', $id)->first();

        return $row === null ? null : Draft::fromRow((array) $row);
    }

    public function insert(array $row, array $personal): void
    {
        $this->table(self::ENTRIES)->insert($row);
        if ($personal !== []) {
            $this->table(self::PERSONAL)->insert(array_map(static fn (PersonalValue $p): array => [
                'chain' => $row['chain'], 'seq' => $row['seq'], 'entry_id' => $row['id'], 'slot' => $p->slot, 'value' => $p->value,
                'salt' => $p->salt, 'person_type' => $p->personType, 'person_id' => $p->personId,
            ], $personal));
        }
    }

    public function find(string $chain, string $id): ?array
    {
        return self::rows($this->table(self::ENTRIES)->where('chain', $chain)->where('id', $id)->limit(1))[0] ?? null;
    }

    public function page(string $chain, int $after, int $limit): array
    {
        return self::rows($this->table(self::ENTRIES)->where('chain', $chain)->where('seq', '>', $after)->orderBy('seq')->limit($limit));
    }

    public function entriesAt(string $chain, array $seqs): array
    {
        return self::rows($this->table(self::ENTRIES)->where('chain', $chain)->whereIntegerInRaw('seq', $seqs)->orderBy('seq'));
    }

    public function lastSeq(string $chain): int
    {
        return (int) $this->table(self::ENTRIES)->where('chain', $chain)->max('seq');
    }

    public function newest(string $chain, string $event, int $upTo): ?array
    {
        return self::rows($this->table(self::ENTRIES)->where('chain', $chain)->where('event', $event)->where('seq', '<=', $upTo)
            ->orderByDesc('seq')->limit(1))[0] ?? null;
    }

    public function firstSeqFrom(string $chain, string $cutoff): ?int
    {
        $seq = $this->table(self::ENTRIES)->where('chain', $chain)->where('at', '>=', $cutoff)->min('seq');

        return $seq === null ? null : (int) $seq;
    }

    public function personal(string $chain, int $from, int $to): array
    {
        return self::rows($this->table(self::PERSONAL)->where('chain', $chain)->whereBetween('seq', [$from, $to]));
    }

    public function personalAt(string $chain, array $seqs): array
    {
        return self::rows($this->table(self::PERSONAL)->where('chain', $chain)->whereIntegerInRaw('seq', $seqs));
    }

    public function chainsOf(string $type, string $id): array
    {
        return self::sorted($this->table(self::PERSONAL)->where('person_type', $type)->where('person_id', $id)->distinct()->pluck('chain')->all());
    }

    public function valuesOf(string $chain, string $type, string $id): array
    {
        // A locking read, so that MySQL shows what was sealed after an outer transaction began.
        return $this->table(self::PERSONAL)->where('chain', $chain)->where('person_type', $type)->where('person_id', $id)
            ->orderBy('seq')->orderBy('id')->lockForUpdate()->get(['seq', 'slot'])
            ->map(static fn (object $row): array => ['seq' => (int) $row->seq, 'slot' => (string) $row->slot])->all();
    }

    public function clear(string $chain, array $values, string $erasedBy, ?string $pseudonym): void
    {
        $bySlot = [];
        foreach ($values as $value) {
            $bySlot[$value['slot']][] = $value['seq'];
        }
        foreach ($bySlot as $slot => $seqs) {
            $this->table(self::PERSONAL)->where('chain', $chain)->whereIntegerInRaw('seq', $seqs)->where('slot', (string) $slot)->update([
                'value' => null, 'salt' => null, 'person_type' => PersonalValue::ERASED, 'person_id' => $pseudonym, 'erased_by' => $erasedBy,
            ]);
        }
    }

    public function deleteThrough(string $chain, int $seq): void
    {
        $this->table(self::PERSONAL)->where('chain', $chain)->where('seq', '<=', $seq)->delete();
        $this->table(self::ENTRIES)->where('chain', $chain)->where('seq', '<=', $seq)->delete();
    }

    public function search(Criteria $criteria, int $limit): array
    {
        $c = $criteria;
        $query = $this->table(self::ENTRIES);
        foreach (['chain' => $c->chain, 'event' => $c->event, 'act' => $c->act, 'outcome' => $c->outcome, 'actor_kind' => $c->actorKind, 'actor_id' => $c->actorId] as $column => $value) {
            if ($value !== null) {
                $query->where($column, $value);
            }
        }
        if ($c->actorPerson !== null) {
            $query->whereExists(self::holds(PersonalValue::ACTOR, $c->actorPerson));
        }
        if ($c->subject !== null) {
            [$type, $id] = $c->subject;
            $query->where(static function (Builder $q) use ($type, $id): void {
                $q->where(static fn (Builder $q) => $q->where('subject_type', $type)->when($id !== null, static fn (Builder $q) => $q->where('subject_id', $id)));
                if ($id !== null) {
                    // A person's id is not in the entry. It is beside it.
                    $q->orWhereExists(self::holds(PersonalValue::SUBJECT, [$type, $id]));
                }
            });
        }
        $query->when($c->from !== null, static fn (Builder $q) => $q->where('at', '>=', $c->from))
            ->when($c->until !== null, static fn (Builder $q) => $q->where('at', '<', $c->until))
            ->when($c->beforeSeq !== null, static fn (Builder $q) => $q->where('seq', '<', $c->beforeSeq))
            ->when($c->beforeAt !== null, static fn (Builder $q) => $q->where(static fn (Builder $q) => $q
                ->where('at', '<', $c->beforeAt[0])
                ->orWhere(static fn (Builder $q) => $q->where('at', $c->beforeAt[0])->where('id', '<', $c->beforeAt[1]))));

        return self::rows(($c->chain === null ? $query->orderByDesc('at')->orderByDesc('id') : $query->orderByDesc('seq'))->limit($limit));
    }

    public function correctionsOf(array $ids): array
    {
        return array_map(static fn (object $row): array => (array) $row,
            $this->table(self::ENTRIES)->whereIn('corrects', $ids)->orderBy('seq')->get(['chain', 'corrects', 'id'])->all());
    }

    private function takeTurn(string $chain): int
    {
        // Always changes the row: MySQL counts rows changed, not rows found.
        return $this->table(self::CHAINS)->where('chain', $chain)->increment('turn');
    }

    private function canRetry(Throwable $e): bool
    {
        return $e instanceof UniqueConstraintViolationException || new ConcurrencyErrorDetector()->causedByConcurrencyError($e);
    }

    /** Always the connection that writes: a replica that lags would look like a broken chain. */
    private function table(string $table): Builder
    {
        return $this->connection()->table($table)->useWritePdo();
    }

    /**
     * @param  array{string, string|null}  $person
     * @return Closure(Builder): mixed
     */
    private static function holds(string $slot, array $person): Closure
    {
        return static fn (Builder $q) => $q->from(self::PERSONAL)
            ->whereColumn(self::PERSONAL.'.chain', self::ENTRIES.'.chain')->whereColumn(self::PERSONAL.'.seq', self::ENTRIES.'.seq')
            ->where('slot', $slot)->where('person_type', $person[0])->where('person_id', $person[1]);
    }

    /** @return list<array<string, mixed>> */
    private static function rows(Builder $query): array
    {
        return $query->get()->map(static fn (object $row): array => ['seq' => (int) $row->seq] + (array) $row)->all();
    }

    /**
     * Byte order, which a database's own collation may not be.
     *
     * @param  array<array-key, mixed>  $chains
     * @return list<string>
     */
    private static function sorted(array $chains): array
    {
        $chains = array_map(strval(...), array_values($chains));
        sort($chains, SORT_STRING);

        return $chains;
    }

    private static function headOf(object $row): ChainHead
    {
        $verified = $row->verified_mac === null ? null : new VerifiedState(
            (int) $row->verified_seq, (string) $row->verified_hash, (string) $row->verified_at, $row->verified_full_at, $row->verified_problem,
            $row->verified_problem_seq === null ? null : (int) $row->verified_problem_seq, $row->verified_mac,
        );

        return new ChainHead((string) $row->chain, (int) $row->last_seq, (string) $row->last_hash, (string) $row->mac, (int) $row->pruned_seq, $verified);
    }
}
