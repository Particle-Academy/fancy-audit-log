<?php

declare(strict_types=1);

namespace FancyAuditLog;

use Closure;

/**
 * Where the log is kept. It moves rows and holds locks; every rule about what
 * a row means, and whether to believe it, is in the classes that use it.
 *
 * Rows are arrays with the column names of the migration.
 */
interface Store
{
    /**
     * Save an entry to the inbox: one plain insert.
     *
     * @param  array<string, string>  $row  from {@see HeadKeys::signed()}
     */
    public function save(#[\SensitiveParameter] array $row): void;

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

    /** @return list<string> every chain that an entry or a personal row names, whether or not it has a row of its own */
    public function chainsStored(): array;

    /**
     * The oldest waiting rows, as stored. None of them is to be believed before
     * its keyed check. Refused rows no longer wait.
     *
     * @return list<array<string, mixed>>
     */
    public function waiting(string $chain, int $limit): array;

    /** @return list<string> chains that have waiting rows */
    public function chainsWaiting(): array;

    /** @return array{count: int, oldest: string|null} */
    public function waitingInfo(string $chain): array;

    /** Take a row out of the inbox. False when somebody else already has. */
    public function claim(int $position): bool;

    /** @return array<string, mixed>|null */
    public function findWaiting(string $chain, string $id): ?array;

    /** @return array<string, mixed>|null */
    public function inboxRow(int $position): ?array;

    /** Set a row aside, with the reason; or put it back, with null. False when it is not there any more. */
    public function refuse(int $position, ?string $problem): bool;

    /** Name the entry in which an operator's decision about a refused row is recorded. */
    public function resolve(int $position, string $entryId): void;

    /**
     * @param  int|null  $after  null begins at the very first row: a position can be zero or less
     * @return list<array<string, mixed>> refused rows with `position > $after`, of one chain or of all
     */
    public function refused(?string $chain, ?int $after, int $limit): array;

    /** Whether any chain has an entry with this id. */
    public function knows(string $id): bool;

    /**
     * @param  array<string, mixed>  $row
     * @param  list<PersonalValue>  $personal
     */
    public function insert(array $row, #[\SensitiveParameter] array $personal): void;

    /** @return array<string, mixed>|null */
    public function find(string $chain, string $id): ?array;

    /**
     * @param  int|null  $after  null begins at the very first row, whatever its number
     * @return list<array<string, mixed>> entries with `$after < seq`, in `seq` order
     */
    public function page(string $chain, ?int $after, int $limit): array;

    /** @return list<array<string, mixed>> entries of one event with `$after < seq`, in `seq` order */
    public function pageOf(string $chain, string $event, int $after, int $limit): array;

    /**
     * @param  list<int>  $seqs
     * @return list<array<string, mixed>> exactly these entries, in `seq` order
     */
    public function entriesAt(string $chain, array $seqs): array;

    /** The highest `seq` stored, whatever the chain row says. The highest there can be when it is not a number. */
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

    /** The first `seq` up to `$low` or after `$high` that has a personal row and no entry. */
    public function strayPersonal(string $chain, int $low, int $high): ?int;

    /** Whether anybody was ever filed under this type. */
    public function hasPersonType(string $type): bool;

    /** @return list<string> chains holding values of this person */
    public function chainsOf(string $type, #[\SensitiveParameter] string $id): array;

    /**
     * This person's values in one chain, in `seq` order.
     *
     * @param  int|null  $only  one entry's
     * @return list<array{seq: int, slot: string}>
     */
    public function valuesOf(string $chain, string $type, #[\SensitiveParameter] string $id, ?int $after, int $limit, ?int $only = null): array;

    /** @return list<int> the numbers of the entries that hold values of this person, after `$after` */
    public function seqsOf(string $chain, string $type, #[\SensitiveParameter] string $id, ?int $after, int $limit): array;

    /** How many values of this person there are, in every chain. */
    public function countOf(string $type, #[\SensitiveParameter] string $id): int;

    /**
     * Clear values and their salts, and file them under the pseudonym.
     *
     * @param  list<array{seq: int, slot: string}>  $values
     * @return int how many rows those are
     */
    public function clear(string $chain, array $values, string $erasedBy, ?string $pseudonym): int;

    /**
     * Add somebody to the list of erased people, or move their time.
     *
     * @param  array{who: string, erased_at: string, pseudonym: string|null, mac: string}  $row
     */
    public function rememberErased(array $row): void;

    /**
     * @param  list<string>  $who
     * @return list<array<string, mixed>>
     */
    public function erased(array $who): array;

    /** Run this once the outermost open transaction has committed. False, and nothing is run, when none is open. */
    public function whenCommitted(Closure $work): bool;

    /** Delete entries up to and including `$seq`, with their personal rows. */
    public function deleteThrough(string $chain, int $seq): void;

    /** @return list<array<string, mixed>> entries matching the criteria, newest first */
    public function search(#[\SensitiveParameter] Criteria $criteria, int $limit): array;

    /**
     * @param  list<string>  $ids
     * @return list<array{chain: string, corrects: string, count: int}> how often each was corrected, when it was
     */
    public function correctionCounts(array $ids): array;

    /** @return list<string> the newest corrections of one entry, oldest first */
    public function correctionsOf(string $chain, string $id, int $limit): array;
}
