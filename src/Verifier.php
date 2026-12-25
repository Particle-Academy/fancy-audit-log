<?php

declare(strict_types=1);

namespace FancyAuditLog;

use DateInterval;
use FancyHashChain\HashChain;
use stdClass;

/**
 * Reads stored chains back and names the problems in each, the worst first. It trusts no
 * column: a hash is taken over the stored text, and every repeated column is
 * compared with that text.
 *
 * It cannot see an old copy of the entries put back together with the matching
 * chain row, nor anything done by somebody who holds both the database and the
 * application key. Keep the head it reports somewhere else for that.
 */
final class Verifier
{
    public const SEQUENCE_GAP = 'sequence_gap';

    public const BROKEN_LINK = 'broken_link';

    public const HASH_MISMATCH = 'hash_mismatch';

    public const UNKNOWN_VERSION = 'unknown_version';

    public const COLUMN_MISMATCH = 'column_mismatch';

    public const PERSONAL_MISSING = 'personal_missing';

    public const PERSONAL_MISMATCH = 'personal_mismatch';

    public const HEAD_MISMATCH = 'head_mismatch';

    public const CHAIN_MISSING = 'chain_missing';

    public const PRUNE_MISMATCH = 'prune_mismatch';

    /** The chain is there, and the platform chain does not know it: the platform chain was deleted and began again. */
    public const OPENING_MISSING = 'opening_missing';

    /** A value that an erasure entry says is gone is there again: the personal rows were put back, from a backup or by somebody. Erase that person again. */
    public const ERASURE_UNDONE = 'erasure_undone';

    /**
     * The chain is good, and the keyed check of an entry in it is not: it was made with an application key that is no longer
     * listed, or it was changed. Which of the two cannot be told.
     */
    public const NOT_VERIFIABLE = 'not_verifiable';

    /** The inbox holds rows that this package did not write, or that were changed. They are not part of the chain. */
    public const WAITING_REFUSED = 'waiting_refused';

    /** Entries have waited longer than the limit, so sealing does not work. */
    public const WAITING_TOO_LONG = 'waiting_too_long';

    /** No verdict: the chain was pruned or erased from again and again while it was read. */
    public const MOVED = 'moved_during_run';

    /** Problems beside a chain that is itself good. */
    public const WAITING = [self::WAITING_REFUSED, self::WAITING_TOO_LONG];

    /**
     * From the least serious to the most. What is not listed is a chain that does not agree with itself, and comes between
     * the two parts. A report names everything that was found, so this only decides what is said first.
     */
    private const LESS = [
        // Perhaps nothing but a key that is no longer listed.
        self::NOT_VERIFIABLE,
        self::WAITING_TOO_LONG,
        self::WAITING_REFUSED,
        self::MOVED,
        // Often a restored backup.
        self::ERASURE_UNDONE,
        // Written by a newer version of this package, usually. Its hash is good.
        self::UNKNOWN_VERSION,
    ];

    /** A chain that was deleted. What is stored now may be good, and is not the whole of it. */
    private const MORE = [self::OPENING_MISSING, self::CHAIN_MISSING];

    public function __construct(
        private readonly Store $store,
        private readonly HeadKeys $keys,
        private readonly Clock $clock,
        private readonly Limits $limits,
    ) {}

    public static function seriousness(string $problem): int
    {
        $less = array_search($problem, self::LESS, true);
        $more = array_search($problem, self::MORE, true);

        return match (true) {
            $less !== false => $less,
            $more !== false => count(self::LESS) + 1 + $more,
            default => count(self::LESS),
        };
    }

    /**
     * Every chain there is, and every chain the platform chain says was opened.
     *
     * @return list<VerificationReport>
     */
    public function all(bool $sinceLast = false): array
    {
        return StoreFailed::guard('verifying', function () use ($sinceLast): array {
            // The chains first and their openings second: a chain that begins in between is then in both or only in the second.
            $names = [...$this->store->chains(), ...$this->store->chainsStored(), ...$this->store->chainsWaiting()];
            foreach ($this->refused(null) as $row) {
                if (! in_array($row['chain'], $names, true) && ! InboxDesk::isResolved($this->store, $row)) {
                    $names[] = (string) $row['chain'];
                }
            }
            $openings = $this->openings();
            $names = [...$names, ...$openings->chains()];
            $names = $names === [] ? [] : array_unique([...$names, Chains::PLATFORM]);
            sort($names, SORT_STRING);

            return array_map(fn (string $chain): VerificationReport => $this->chain($chain, $sinceLast, $openings), array_values($names));
        });
    }

    public function openings(): Openings
    {
        return Openings::read($this->store, $this->limits->verifyPage);
    }

    /**
     * One chain. Whether it was deleted and started again is known from the
     * platform chain, so verify that one as well.
     *
     * @param  Openings|null  $openings  read when null
     */
    public function chain(string $chain, bool $sinceLast = false, ?Openings $openings = null): VerificationReport
    {
        return StoreFailed::guard('verifying', fn (): VerificationReport => $this->check($chain, $sinceLast, $openings));
    }

    private function check(string $chain, bool $sinceLast, ?Openings $openings): VerificationReport
    {
        $before = $this->store->head($chain)?->verified;
        for ($try = 1; ; $try++) {
            try {
                $report = $this->walk($chain, $sinceLast ? $this->resumable($chain, $before) : null);
                if ($report->problem === self::CHAIN_MISSING && $this->store->head($chain) !== null) {
                    throw new MovedDuringRun("Audit chain [{$chain}] began during the run.");
                }
                break;
            } catch (MovedDuringRun) {
                if ($try > $this->limits->verifyRestarts) {
                    // Nothing can be said about its entries. What is beside them is still looked at.
                    $report = new VerificationReport($chain)->failed(self::MOVED, null);
                    $report->full = false;
                    break;
                }
            }
        }
        $openings ??= $chain === Chains::PLATFORM ? null : $this->openings();
        $times = $chain === Chains::PLATFORM ? 1 : $openings->of($chain);
        if ($times === 0) {
            // Its first entry may have been sealed after they were read.
            $openings?->catchUp();
            $times = $openings?->of($chain) ?? 0;
        }
        if ($this->store->head($chain) === null) {
            // Never opened, and nothing of it stored: rows in the inbox are all there is.
            if ($times === 0 && $chain !== Chains::PLATFORM && $this->store->lastSeq($chain) === 0 && $this->store->strayPersonal($chain, 0, 0) === null
                && ($report->waiting > 0 || $this->store->refused($chain, null, 1) !== [])) {
                $report->forget();
            }
        } elseif ($times !== 1) {
            // Opened twice is a chain that was deleted and started again.
            $report->failed($times === 0 ? self::OPENING_MISSING : self::CHAIN_MISSING, null);
        }
        $this->lookAtInbox($report);
        $this->remember($report, $before);

        return $report;
    }

    private function lookAtInbox(VerificationReport $report): void
    {
        foreach ($this->refused($report->chain) as $row) {
            if (! InboxDesk::isResolved($this->store, $row)) {
                $report->refused[] = (int) $row['position'];
            }
            if (count($report->refused) >= $this->limits->verifyPage) {
                break;
            }
        }
        $longest = Text::time($this->clock->now()->sub(new DateInterval("PT{$this->limits->waitingMinutes}M")));
        if ($report->refused !== []) {
            $report->failed(self::WAITING_REFUSED, null);
        }
        if ($report->oldestWaiting !== null && $report->oldestWaiting < $longest) {
            $report->failed(self::WAITING_TOO_LONG, null);
        }
    }

    /** @return iterable<array<string, mixed>> */
    private function refused(?string $chain): iterable
    {
        return Pages::each(fn (?int $after): array => $this->store->refused($chain, $after, $this->limits->verifyPage), 'position');
    }

    /** The last good position, when it can be believed. After a failure only a full run will do. */
    private function resumable(string $chain, ?VerifiedState $state): ?VerifiedState
    {
        return $state !== null && $state->seq > 0 && ($state->problem === null || in_array($state->problem, self::WAITING, true)) && $this->keys->stateIsValid($chain, $state) ? $state : null;
    }

    private function walk(string $chain, ?VerifiedState $from): VerificationReport
    {
        // The end is fixed here, so entries added during the run do not extend it.
        $stored = $this->store->lastSeq($chain);
        $head = $this->store->head($chain);
        $waiting = $this->store->waitingInfo($chain);
        $report = new VerificationReport($chain, waiting: $waiting['count'], oldestWaiting: $waiting['oldest']);
        if ($head === null) {
            return $report->failed(self::CHAIN_MISSING, null);
        }

        [$base, $previous] = [0, HashChain::GENESIS];
        $pruned = $this->store->newest($chain, Pruner::PRUNED, $head->seq);
        if ($pruned !== null) {
            // Believed for now: this entry is itself further along the walk.
            $said = json_decode((string) $pruned['body'])->payload ?? null;
            [$base, $previous] = [(int) ($said->upTo ?? 0), (string) ($said->lastHash ?? '')];
        }
        $first = $this->store->page($chain, null, 1)[0] ?? null;
        if ($first !== null && (int) $first['seq'] < 1) {
            return $report->failed(self::SEQUENCE_GAP, (int) $first['seq']);
        }
        if ($pruned !== null && $first !== null && ((int) $first['seq'] !== $base + 1 || $first['prev_hash'] !== $previous)) {
            return $this->unlessMoved($head, $report->failed(self::PRUNE_MISMATCH, (int) $first['seq']));
        }
        if ($first !== null && $head->prunedSeq !== $base) {
            return $this->unlessMoved($head, $report->failed(self::PRUNE_MISMATCH, (int) $first['seq']));
        }
        if ($from !== null && $from->seq > $base) {
            [$base, $previous] = [$from->seq, $from->hash];
            $report->full = false;
        }
        [$report->headSeq, $report->headHash] = [$base, $previous];

        $gone = Erasures::read($this->store, $chain, $base, $head->seq, $this->limits->verifyPage);
        $erasures = [];
        $lastSealed = '';
        for ($after = $base; $after < $head->seq; $after = $base) {
            $rows = $this->store->page($chain, $after, min($this->limits->verifyPage, $head->seq - $after));
            if ($rows === []) {
                break;
            }
            $personal = $twice = [];
            foreach ($this->store->personal($chain, (int) $rows[0]['seq'], (int) $rows[array_key_last($rows)]['seq']) as $value) {
                $twice[(int) $value['seq']] = ($twice[(int) $value['seq']] ?? false) || isset($personal[(int) $value['seq']][(string) $value['slot']]);
                $personal[(int) $value['seq']][(string) $value['slot']] = $value;
            }
            foreach ($rows as $row) {
                $seq = (int) $row['seq'];
                if ($seq > $head->seq) {
                    break 2;
                }
                $problem = match (true) {
                    $seq !== $base + 1 => self::SEQUENCE_GAP,
                    $row['prev_hash'] !== $previous => self::BROKEN_LINK,
                    Entry::hash($previous, (string) $row['body']) !== $row['hash'] => self::HASH_MISMATCH,
                    default => null,
                };
                $body = $problem === null ? Entry::known((string) $row['body']) : null;
                if ($body !== null) {
                    $problem = ($this->columnProblem($row, $body)
                        ?? (($twice[$seq] ?? false) ? self::PERSONAL_MISMATCH : null)
                        ?? $this->personalProblem($chain, $seq, $body, $personal[$seq] ?? [], $head->seq, $gone, $erasures, $report));
                }
                if ($problem !== null && $problem !== self::ERASURE_UNDONE) {
                    return $this->unlessMoved($head, $report->failed($problem, $seq));
                }
                // These say nothing about the entries after this one, so the walk goes on: something worse may follow.
                $milder = array_filter([
                    $problem,
                    $body === null ? self::UNKNOWN_VERSION : null,
                    $this->keys->entryIsValid($chain, $seq, (string) $row['hash'], (string) ($row['mac'] ?? '')) ? null : self::NOT_VERIFIABLE,
                ]);
                foreach ($milder as $found) {
                    if (! in_array($found, array_column($report->problems, 'problem'), true)) {
                        $report->failed($found, $seq);
                    }
                }
                if ($body !== null) {
                    $report->clockWentBack += $body->sealedAt < $lastSealed ? 1 : 0;
                    $lastSealed = $body->sealedAt;
                }
                [$base, $previous] = [$seq, (string) $row['hash']];
                if ($report->ok) {
                    // The next short run starts here, so never after a problem.
                    $report->checked++;
                    [$report->headSeq, $report->headHash] = [$base, $previous];
                }
            }
        }

        if ($base !== $head->seq || $previous !== $head->hash || ! $this->keys->headIsValid($head)) {
            return $this->unlessMoved($head, $report->failed(self::HEAD_MISMATCH, $head->seq));
        }
        if ($stored > $head->seq) {
            return $report->failed(self::HEAD_MISMATCH, $stored);
        }
        $stray = $this->store->strayPersonal($chain, $head->prunedSeq, $head->seq);
        if ($stray !== null) {
            return $this->unlessMoved($head, $report->failed(self::PERSONAL_MISMATCH, $stray));
        }

        return $report;
    }

    /** @param array<string, mixed> $row */
    private function columnProblem(array $row, stdClass $body): ?string
    {
        if ((int) $row['seq'] !== $body->seq) {
            return self::COLUMN_MISMATCH;
        }
        foreach (Entry::columns($body) as $column => $value) {
            if ($row[$column] !== $value) {
                return self::COLUMN_MISMATCH;
            }
        }

        return null;
    }

    /**
     * @param  array<string, array<string, mixed>>  $rows  the entry's personal rows by slot
     * @param  array<string, stdClass|null>  $erasures  erasure entries already read
     */
    private function personalProblem(string $chain, int $seq, stdClass $body, array $rows, int $end, Erasures $gone, array &$erasures, VerificationReport $report): ?string
    {
        $digests = Entry::digests($body);
        $undone = null;
        foreach ($digests as $slot => $digest) {
            $row = $rows[$slot] ?? null;
            if ($row === null) {
                return self::PERSONAL_MISSING;
            }
            if ($row['value'] === null) {
                $erasure = $this->erasureOf($chain, $seq, $slot, $row, $end, $erasures);
                if ($erasure === null) {
                    return self::PERSONAL_MISSING;
                }
                if ($row['salt'] !== null || $row['entry_id'] !== $body->id || $row['person_type'] !== PersonalValue::ERASED
                    || Eraser::filedUnder($erasure->id, $row['person_id']) !== ($erasure->payload->filedUnder ?? null)) {
                    return self::PERSONAL_MISMATCH;
                }
                $report->erased++;

                continue;
            }
            if ($row['salt'] === null || $row['entry_id'] !== $body->id
                || ! hash_equals($digest, PersonalValue::digest($slot, (string) $row['value'], (string) $row['salt']))) {
                return self::PERSONAL_MISMATCH;
            }
            if ($gone->cover(PersonalValue::group($slot), $seq)) {
                // The value that names its owner may still be erased, so that is not compared.
                $undone = self::ERASURE_UNDONE;

                continue;
            }
            if ($row['erased_by'] !== null || $this->owner($body, $slot, $rows) !== [$row['person_type'], $row['person_id']]) {
                return self::PERSONAL_MISMATCH;
            }
        }

        return array_diff_key($rows, $digests) === [] ? $undone : self::PERSONAL_MISMATCH;
    }

    /**
     * The person a value must be filed under, from the values themselves.
     *
     * @param  array<string, array<string, mixed>>  $rows
     * @return array{string|null, string|null}
     */
    private function owner(stdClass $body, string $slot, array $rows): array
    {
        $owner = $rows[Entry::ownerSlot($body, $slot) ?? '']['value'] ?? null;
        $person = $owner === null ? null : json_decode((string) $owner);
        $person = str_starts_with($slot, PersonalValue::NAMED) ? ($person->person ?? null) : $person;

        return [$person->type ?? null, $person->id ?? null];
    }

    /**
     * The erasure entry a cleared value names, when that entry covers it. Without
     * this, anybody could delete an address and call it an erasure.
     *
     * @param  array<string, mixed>  $row
     * @param  array<string, stdClass|null>  $erasures
     */
    private function erasureOf(string $chain, int $seq, string $slot, array $row, int $end, array &$erasures): ?stdClass
    {
        $id = $row['erased_by'];
        if (! is_string($id)) {
            return null;
        }
        if (! array_key_exists($id, $erasures)) {
            if (count($erasures) >= $this->limits->verifyPage) {
                $erasures = [];
            }
            $entry = $this->store->find($chain, $id);
            $body = $entry === null ? null : Entry::known((string) $entry['body']);
            if (($body->seq ?? 0) > $end) {
                throw new MovedDuringRun("Audit chain [{$chain}] had values erased during the run.");
            }
            $erasures[$id] = ($body->event ?? null) === Eraser::ERASED && ($body->act ?? null) === Act::Maintenance->value ? $body : null;
        }
        $erasure = $erasures[$id];

        return $erasure !== null && $erasure->seq > $seq && Eraser::covers($erasure->payload->seqs->{PersonalValue::group($slot)} ?? null, $seq) ? $erasure : null;
    }

    /** Pruning during a run moves the start under it. That is not a problem with the chain, so the run begins again. */
    private function unlessMoved(ChainHead $head, VerificationReport $report): VerificationReport
    {
        if ($this->store->head($head->chain)?->prunedSeq !== $head->prunedSeq) {
            throw new MovedDuringRun("Audit chain [{$head->chain}] was pruned during the run.");
        }

        return $report;
    }

    private function remember(VerificationReport $report, ?VerifiedState $before): void
    {
        if ($this->store->head($report->chain) === null) {
            return;
        }
        $now = Text::time($this->clock->now());
        $fullAt = $before !== null && $this->keys->stateIsValid($report->chain, $before) ? $before->fullAt : null;
        $state = new VerifiedState($report->headSeq, $report->headHash, $now, $report->full && $report->chainIsGood() ? $now : $fullAt, $report->problem, $report->problemSeq);
        $this->store->saveVerified($report->chain, $state->withMac($this->keys->state($report->chain, $state)));
    }
}
