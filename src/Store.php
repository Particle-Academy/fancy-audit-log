<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * Where the log is kept. It moves rows and holds locks; every rule about what
 * a row means is in the classes that use it.
 *
 * Rows are arrays with the column names of the migration.
 */
interface Store
{
    /** Save an entry to the inbox: one plain insert. */
    public function save(Draft $draft): void;

    /**
     * Run `$work` with the chain held, in one short transaction. The chain row
     * is WRITTEN before anything is read, so a second writer waits. The row is
     * created when missing. Everything rolls back if `$work` throws.
     *
     * @template T
     *
     * @param  callable(ChainHead, bool): T  $work  the head as it is now, and whether it was just created
     * @return T
     */
    public function locked(string $chain, callable $work): mixed;

    /** Inside {@see self::locked()} only. */
    public function saveHead(ChainHead $head): void;

    public function saveVerified(string $chain, VerifiedState $state): void;

    public function head(string $chain): ?ChainHead;

    /** @return list<string> every chain that has a row, in byte order */
    public function chains(): array;

    /** @return list<Draft> the oldest waiting entries */
    public function waiting(string $chain, int $limit): array;

    /** @return list<string> chains that have waiting entries */
    public function chainsWaiting(): array;

    /** @return array{count: int, oldest: string|null} */
    public function waitingInfo(string $chain): array;

    /** Take a waiting entry out of the inbox. False when somebody else already has. */
    public function claim(Draft $draft): bool;

    public function findWaiting(string $chain, string $id): ?Draft;

    /**
     * @param  array<string, mixed>  $row
     * @param  list<PersonalValue>  $personal
     */
    public function insert(array $row, array $personal): void;

    /** @return array<string, mixed>|null */
    public function find(string $chain, string $id): ?array;

    /**
     * @return list<array<string, mixed>> entries with `$after < seq`, in `seq` order
     */
    public function page(string $chain, int $after, int $limit): array;

    /**
     * @param  list<int>  $seqs
     * @return list<array<string, mixed>> exactly these entries, in `seq` order
     */
    public function entriesAt(string $chain, array $seqs): array;

    /** The highest `seq` stored, whatever the chain row says. */
    public function lastSeq(string $chain): int;

    /** @return array<string, mixed>|null the newest entry of a maintenance event at or before `$upTo` */
    public function newest(string $chain, string $event, int $upTo): ?array;

    /** The first `seq` whose `at` is not before `$cutoff`, or null when every entry is older. */
    public function firstSeqFrom(string $chain, string $cutoff): ?int;

    /** @return list<array<string, mixed>> personal rows of entries `$from` to `$to` */
    public function personal(string $chain, int $from, int $to): array;

    /**
     * @param  list<int>  $seqs
     * @return list<array<string, mixed>> personal rows of exactly these entries
     */
    public function personalAt(string $chain, array $seqs): array;

    /** @return list<string> chains holding values of this person */
    public function chainsOf(string $type, string $id): array;

    /** @return list<array{seq: int, slot: string}> this person's values in one chain, in `seq` order */
    public function valuesOf(string $chain, string $type, string $id): array;

    /**
     * Clear values and their salts, and file them under the pseudonym.
     *
     * @param  list<array{seq: int, slot: string}>  $values
     */
    public function clear(string $chain, array $values, string $erasedBy, ?string $pseudonym): void;

    /** Delete entries up to and including `$seq`, with their personal rows. */
    public function deleteThrough(string $chain, int $seq): void;

    /** @return list<array<string, mixed>> entries matching the criteria, newest first */
    public function search(Criteria $criteria, int $limit): array;

    /**
     * @param  list<string>  $ids
     * @return list<array{chain: string, corrects: string, id: string}> the corrections of these entries, oldest first
     */
    public function correctionsOf(array $ids): array;
}
