<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use Closure;
use FancyAuditLog\AuditException;
use FancyAuditLog\ChainHead;
use FancyAuditLog\Criteria;
use FancyAuditLog\Limits;
use FancyAuditLog\PersonalValue;
use FancyAuditLog\Store;
use FancyAuditLog\VerifiedState;
use FancyHashChain\HashChain;
use Illuminate\Database\ConcurrencyErrorDetector;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\Query\Expression;
use Illuminate\Database\UniqueConstraintViolationException;
use Throwable;

/** The five tables, on SQLite, MySQL and PostgreSQL. */
final class DatabaseStore implements Store
{
    private const CHAINS = 'audit_log_chains';

    private const INBOX = 'audit_log_inbox';

    private const ENTRIES = 'audit_log_entries';

    private const PERSONAL = 'audit_log_personal';

    private const ERASED = 'audit_log_erased';

    /** How many chains are held right now, one inside the other. */
    private int $holding = 0;

    /** Whether the app had a transaction open when the first of them was taken. */
    private bool $inside = false;

    /** @param Closure(): Connection $connection asked for each time, because a host may purge and reconnect */
    public function __construct(private readonly Closure $connection, private readonly Limits $limits) {}

    public function connection(): Connection
    {
        return ($this->connection)();
    }

    public function save(#[\SensitiveParameter] array $row): void
    {
        $db = $this->connection();
        $insert = fn () => $this->table(self::INBOX)->insert($row);
        // Inside a transaction a savepoint goes round it: on PostgreSQL a failed insert would otherwise
        // end the app's own transaction, and an app that chose `report` was promised its action goes on.
        $db->transactionLevel() > 0 ? $db->transaction($insert) : $insert();
    }

    public function locked(string $chain, callable $work): mixed
    {
        $db = $this->connection();
        $holding = $this->holding;
        $inside = $holding === 0 ? $db->transactionLevel() > 0 : $this->inside;
        for ($try = 1; ; $try++) {
            try {
                return $db->transaction(function () use ($db, $chain, $work, $holding, $inside): mixed {
                    // The write comes before any read. SQLite then waits its turn instead of failing when a read
                    // turns into a write, MySQL takes its snapshot only after it has the chain, and PostgreSQL holds the row.
                    // One statement: on MySQL an update that finds nothing locks the gap, and two that open a chain deadlock.
                    $turn = $db->getQueryGrammar()->wrap(self::CHAINS.'.turn');
                    $this->table(self::CHAINS)->upsert([[
                        'chain' => $chain, 'turn' => 0, 'last_seq' => 0, 'last_hash' => HashChain::GENESIS, 'mac' => '', 'pruned_seq' => 0,
                    ]], ['chain'], ['turn' => new Expression($turn.' + 1')]);
                    $row = $this->table(self::CHAINS)->where('chain', $chain)->lockForUpdate()->first()
                        ?? throw new AuditException('The audit chain row went away while it was held.');

                    [$this->holding, $this->inside] = [$holding + 1, $inside];

                    // Whoever makes the row also writes its check, in the same transaction.
                    return $work(self::headOf($row), (int) $row->turn === 0 && (int) $row->last_seq === 0 && $row->mac === '');
                });
            } catch (Throwable $e) {
                // Inside another transaction there is nothing left to retry in.
                if ($try > $this->limits->sealRetries || $db->transactionLevel() > 0 || ! $this->canRetry($e)) {
                    throw $e;
                }
                $this->holding = $holding;
                usleep($this->limits->sealRetryWaitMs * 1000 * $try);
            } finally {
                $this->holding = $holding;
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
        // No lock: it would wait for every other request that audited and has not committed. claim() settles who seals a row.
        return $this->table(self::INBOX)->whereNull('refused')->where('chain', $chain)->orderBy('position')->limit($limit)->get()
            ->map(static fn (object $row): array => (array) $row)->all();
    }

    public function chainsStored(): array
    {
        $names = $seen = [];
        foreach ([self::ENTRIES, self::PERSONAL] as $table) {
            // From one name to the next through the index: one short read per chain, however many rows each has.
            // A name that comes twice is no text, and would come for ever.
            for ($name = $this->table($table)->min('chain'); $name !== null && ! isset($seen[$table][$name]); $name = $this->table($table)->where('chain', '>', $name)->min('chain')) {
                $seen[$table][$name] = true;
                $names[(string) $name] = (string) $name;
            }
        }

        return self::sorted($names);
    }

    public function chainsWaiting(): array
    {
        return self::sorted($this->table(self::INBOX)->whereNull('refused')->distinct()->pluck('chain')->all());
    }

    public function waitingInfo(string $chain): array
    {
        $row = $this->table(self::INBOX)->whereNull('refused')->where('chain', $chain)->selectRaw('count(*) as waiting, min(saved_at) as oldest')->first();

        return ['count' => (int) $row->waiting, 'oldest' => $row->oldest];
    }

    public function claim(int $position): bool
    {
        return $this->table(self::INBOX)->where('position', $position)->delete() === 1;
    }

    public function findWaiting(string $chain, string $id): ?array
    {
        $row = $this->table(self::INBOX)->whereNull('refused')->where('chain', $chain)->where('id', $id)->first();

        return $row === null ? null : (array) $row;
    }

    public function inboxRow(int $position): ?array
    {
        $row = $this->current($this->table(self::INBOX)->where('position', $position))->first();

        return $row === null ? null : (array) $row;
    }

    public function refuse(int $position, ?string $problem): bool
    {
        return $this->table(self::INBOX)->where('position', $position)->update(['refused' => $problem, 'resolved_by' => null]) === 1;
    }

    public function resolve(int $position, string $entryId): void
    {
        $this->table(self::INBOX)->where('position', $position)->update(['resolved_by' => $entryId]);
    }

    public function refused(?string $chain, ?int $after, int $limit): array
    {
        return $this->table(self::INBOX)->whereNotNull('refused')->when($after !== null, static fn (Builder $q) => $q->where('position', '>', $after))
            ->when($chain !== null, static fn (Builder $q) => $q->where('chain', $chain))->orderBy('position')->limit($limit)
            ->get()->map(static fn (object $row): array => (array) $row)->all();
    }

    public function knows(string $id): bool
    {
        // No lock: on an id that is not there MySQL would lock the gap round it, and with it other tenants. The unique key is the net.
        return $this->table(self::ENTRIES)->where('id', $id)->limit(1)->get(['id'])->isNotEmpty();
    }

    public function insert(array $row, #[\SensitiveParameter] array $personal): void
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
        return self::rows($this->current($this->table(self::ENTRIES)->where('chain', $chain)->where('id', $id)->limit(1)))[0] ?? null;
    }

    public function page(string $chain, ?int $after, int $limit): array
    {
        return self::rows($this->current($this->table(self::ENTRIES)->where('chain', $chain)
            ->when($after !== null, static fn (Builder $q) => $q->where('seq', '>', $after))->orderBy('seq')->limit($limit)));
    }

    public function pageOf(string $chain, string $event, int $after, int $limit): array
    {
        return self::rows($this->table(self::ENTRIES)->where('chain', $chain)->where('event', $event)->where('seq', '>', $after)->orderBy('seq')->limit($limit));
    }

    public function entriesAt(string $chain, array $seqs): array
    {
        return self::rows($this->table(self::ENTRIES)->where('chain', $chain)->whereIntegerInRaw('seq', $seqs)->orderBy('seq'));
    }

    public function lastSeq(string $chain): int
    {
        $last = $this->table(self::ENTRIES)->where('chain', $chain)->max('seq');

        // SQLite sorts text after every number, so one such row is the last.
        return $last === null || preg_match('/^-?[0-9]+\z/', (string) $last) === 1 ? (int) $last : PHP_INT_MAX;
    }

    public function newest(string $chain, string $event, int $upTo): ?array
    {
        return self::rows($this->table(self::ENTRIES)->where('chain', $chain)->where('event', $event)->where('seq', '<=', $upTo)
            ->orderByDesc('seq')->limit(1))[0] ?? null;
    }

    public function firstSeqFrom(string $chain, string $cutoff): ?int
    {
        $seq = $this->current($this->table(self::ENTRIES)->where('chain', $chain)->where('at', '>=', $cutoff))->min('seq');

        return $seq === null ? null : (int) $seq;
    }

    public function personal(string $chain, int $from, int $to): array
    {
        return self::rows($this->table(self::PERSONAL)->where('chain', $chain)->whereBetween('seq', [$from, $to]));
    }

    public function personalAt(string $chain, array $seqs): array
    {
        return self::rows($this->current($this->table(self::PERSONAL)->where('chain', $chain)->whereIntegerInRaw('seq', $seqs)));
    }

    public function strayPersonal(string $chain, int $low, int $high): ?int
    {
        $seq = $this->table(self::PERSONAL)->where('chain', $chain)
            ->where(static fn (Builder $q) => $q->where('seq', '<=', $low)->orWhere('seq', '>', $high))
            // In one statement: an entry sealed a moment ago is there together with its values.
            ->whereNotExists(static fn (Builder $q) => $q->from(self::ENTRIES)
                ->whereColumn(self::ENTRIES.'.chain', self::PERSONAL.'.chain')->whereColumn(self::ENTRIES.'.seq', self::PERSONAL.'.seq'))
            ->min('seq');

        return $seq === null ? null : (int) $seq;
    }

    public function hasPersonType(string $type): bool
    {
        return $this->table(self::PERSONAL)->where('person_type', $type)->limit(1)->get(['id'])->isNotEmpty();
    }

    public function chainsOf(string $type, #[\SensitiveParameter] string $id): array
    {
        return self::sorted($this->table(self::PERSONAL)->where('person_type', $type)->where('person_id', $id)->distinct()->pluck('chain')->all());
    }

    public function valuesOf(string $chain, string $type, #[\SensitiveParameter] string $id, ?int $after, int $limit, ?int $only = null): array
    {
        // Without a lock, which would hold up the tenants beside this one. The chain is held, so nothing is added; and inside
        // an app's transaction, where MySQL may show an older state, the erasure is repeated after the commit.
        return $this->table(self::PERSONAL)->where('chain', $chain)->where('person_type', $type)->where('person_id', $id)
            ->when($after !== null, static fn (Builder $q) => $q->where('seq', '>', $after))
            ->when($only !== null, static fn (Builder $q) => $q->where('seq', $only))
            ->orderBy('seq')->orderBy('id')->limit($limit)->get(['seq', 'slot'])
            ->map(static fn (object $row): array => ['seq' => (int) $row->seq, 'slot' => (string) $row->slot])->all();
    }

    public function seqsOf(string $chain, string $type, #[\SensitiveParameter] string $id, ?int $after, int $limit): array
    {
        return array_map(intval(...), $this->table(self::PERSONAL)->where('chain', $chain)->where('person_type', $type)->where('person_id', $id)
            ->when($after !== null, static fn (Builder $q) => $q->where('seq', '>', $after))->distinct()->orderBy('seq')->limit($limit)->pluck('seq')->all());
    }

    public function countOf(string $type, #[\SensitiveParameter] string $id): int
    {
        return $this->table(self::PERSONAL)->where('person_type', $type)->where('person_id', $id)->count();
    }

    public function rememberErased(array $row): void
    {
        $this->table(self::ERASED)->upsert([$row], ['who'], ['erased_at', 'pseudonym', 'mac']);
    }

    public function erased(array $who): array
    {
        return $this->current($this->table(self::ERASED)->whereIn('who', $who))->get()->map(static fn (object $row): array => (array) $row)->all();
    }

    public function whenCommitted(Closure $work): bool
    {
        $db = $this->connection();
        if ($db->transactionLevel() === 0) {
            return false;
        }
        $db->afterCommit($work);

        return true;
    }

    public function clear(string $chain, array $values, string $erasedBy, ?string $pseudonym): int
    {
        $bySlot = [];
        foreach ($values as $value) {
            $bySlot[$value['slot']][] = $value['seq'];
        }
        $rows = 0;
        foreach ($bySlot as $slot => $seqs) {
            // By their own ids, so that MySQL locks these rows and not the gaps between them, where other tenants add theirs.
            $ids = $this->table(self::PERSONAL)->where('chain', $chain)->whereIntegerInRaw('seq', $seqs)->where('slot', (string) $slot)->pluck('id')->all();
            $this->table(self::PERSONAL)->whereIntegerInRaw('id', $ids)->update([
                'value' => null, 'salt' => null, 'person_type' => PersonalValue::ERASED, 'person_id' => $pseudonym, 'erased_by' => $erasedBy,
            ]);
            $rows += count($ids);
        }

        return $rows;
    }

    public function deleteThrough(string $chain, int $seq): void
    {
        $this->table(self::PERSONAL)->where('chain', $chain)->where('seq', '<=', $seq)->delete();
        $this->table(self::ENTRIES)->where('chain', $chain)->where('seq', '<=', $seq)->delete();
    }

    public function search(#[\SensitiveParameter] Criteria $criteria, int $limit): array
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

    public function correctionCounts(array $ids): array
    {
        return $this->table(self::ENTRIES)->whereIn('corrects', $ids)->groupBy('chain', 'corrects')->selectRaw('chain, corrects, count(*) as times')->get()
            ->map(static fn (object $row): array => ['chain' => (string) $row->chain, 'corrects' => (string) $row->corrects, 'count' => (int) $row->times])->all();
    }

    public function correctionsOf(string $chain, string $id, int $limit): array
    {
        return array_reverse($this->table(self::ENTRIES)->where('chain', $chain)->where('corrects', $id)->orderByDesc('seq')->limit($limit)->pluck('id')->all());
    }

    private function canRetry(Throwable $e): bool
    {
        return $e instanceof UniqueConstraintViolationException || new ConcurrencyErrorDetector()->causedByConcurrencyError($e);
    }

    /**
     * The newest committed rows, while a chain is held inside a transaction the
     * app began earlier. MySQL answers a plain read there from a snapshot that
     * may be older than the chain. In a transaction of our own the snapshot is
     * taken after the chain, so a plain read is new enough and holds nobody up.
     * PostgreSQL at its default level and SQLite do not need it.
     */
    private function current(Builder $query): Builder
    {
        return $this->holding > 0 && $this->inside && in_array($this->connection()->getDriverName(), ['mysql', 'mariadb'], true)
            ? $query->sharedLock() : $query;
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
