<?php

declare(strict_types=1);

namespace FancyAuditLog;

use FancyHashChain\HashChain;
use stdClass;

/**
 * Reads stored chains back and names the first problem in each. It trusts no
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

    public function __construct(
        private readonly Store $store,
        private readonly HeadKeys $keys,
        private readonly Clock $clock,
        private readonly Limits $limits,
    ) {}

    /**
     * Every chain there is, and every chain the platform chain says was opened.
     *
     * @return list<VerificationReport>
     */
    public function all(bool $sinceLast = false): array
    {
        $opened = array_count_values($this->opened());
        $names = $this->store->chains();
        if ($names !== [] || $opened !== []) {
            $names = array_unique([...$names, ...array_map(strval(...), array_keys($opened)), Chains::PLATFORM]);
        }
        sort($names, SORT_STRING);

        return array_map(fn (string $chain): VerificationReport => $this->chain($chain, $sinceLast, $opened[$chain] ?? 0), array_values($names));
    }

    /** @param int|null $opened how often the platform chain says it was opened; looked up when null */
    public function chain(string $chain, bool $sinceLast = false, ?int $opened = null): VerificationReport
    {
        $opened ??= array_count_values($this->opened())[$chain] ?? 0;
        $before = $this->store->head($chain)?->verified;
        for ($try = 1; ; $try++) {
            try {
                $report = $this->walk($chain, $sinceLast ? $this->resumable($chain, $before) : null);
                break;
            } catch (MovedDuringRun $moved) {
                if ($try > $this->limits->verifyRestarts) {
                    throw $moved;
                }
            }
        }
        if ($report->ok && $opened > 1) {
            // Opened twice is a chain that was deleted and started again.
            $report = $report->failed(self::CHAIN_MISSING, null);
        }
        $this->remember($report, $before);

        return $report;
    }

    /** @return list<string> */
    private function opened(): array
    {
        $names = [];
        for ($after = 0; $rows = $this->store->page(Chains::PLATFORM, $after, $this->limits->verifyPage); $after = (int) $rows[array_key_last($rows)]['seq']) {
            foreach ($rows as $row) {
                // Read from the body, which the walk of the platform chain checks. Damaged text is reported there.
                $body = json_decode((string) $row['body']);
                if (($body->event ?? null) === Sealer::CHAIN_OPENED && is_string($body->payload->chain ?? null)) {
                    $names[] = $body->payload->chain;
                }
            }
        }

        return $names;
    }

    /** The last good position, when it can be believed. After a failure only a full run will do. */
    private function resumable(string $chain, ?VerifiedState $state): ?VerifiedState
    {
        return $state !== null && $state->seq > 0 && $state->problem === null && $this->keys->stateIsValid($chain, $state) ? $state : null;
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
        $first = $this->store->page($chain, 0, 1)[0] ?? null;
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

        $erasures = [];
        $lastSealed = '';
        for ($after = $base; $after < $head->seq; $after = $base) {
            $rows = $this->store->page($chain, $after, min($this->limits->verifyPage, $head->seq - $after));
            if ($rows === []) {
                break;
            }
            $personal = [];
            foreach ($this->store->personal($chain, (int) $rows[0]['seq'], (int) $rows[array_key_last($rows)]['seq']) as $value) {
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
                if ($problem === null) {
                    $body = Entry::known((string) $row['body']);
                    $problem = $body === null ? self::UNKNOWN_VERSION : ($this->columnProblem($row, $body)
                        ?? $this->personalProblem($chain, $seq, $body, $personal[$seq] ?? [], $head->seq, $erasures, $report));
                }
                if ($problem !== null) {
                    return $this->unlessMoved($head, $report->failed($problem, $seq));
                }
                $report->clockWentBack += $body->sealedAt < $lastSealed ? 1 : 0;
                $lastSealed = $body->sealedAt;
                $report->checked++;
                [$base, $previous] = [$seq, (string) $row['hash']];
                [$report->headSeq, $report->headHash] = [$base, $previous];
            }
        }

        if ($base !== $head->seq || $previous !== $head->hash || ! $this->keys->headIsValid($head)) {
            return $this->unlessMoved($head, $report->failed(self::HEAD_MISMATCH, $head->seq));
        }
        if ($stored > $head->seq) {
            return $report->failed(self::HEAD_MISMATCH, $stored);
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
    private function personalProblem(string $chain, int $seq, stdClass $body, array $rows, int $end, array &$erasures, VerificationReport $report): ?string
    {
        $digests = Entry::digests($body);
        foreach ($digests as $slot => $digest) {
            $row = $rows[$slot] ?? null;
            if ($row === null) {
                return self::PERSONAL_MISSING;
            }
            if ($row['value'] === null) {
                if (! $this->erasedByEntry($chain, $seq, $slot, $row, $end, $erasures)) {
                    return self::PERSONAL_MISSING;
                }
                $report->erased++;

                continue;
            }
            if ($row['salt'] === null || $row['erased_by'] !== null || $row['entry_id'] !== $body->id
                || ! hash_equals($digest, PersonalValue::digest($slot, (string) $row['value'], (string) $row['salt']))
                || $this->owner($body, $slot, $rows) !== [$row['person_type'], $row['person_id']]) {
                return self::PERSONAL_MISMATCH;
            }
        }

        return array_diff_key($rows, $digests) === [] ? null : self::PERSONAL_MISMATCH;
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

        return [$person->type ?? null, $person->id ?? null];
    }

    /**
     * Whether a cleared value is covered by the erasure entry it names. Without
     * this, anybody could delete an address and call it an erasure.
     *
     * @param  array<string, mixed>  $row
     * @param  array<string, stdClass|null>  $erasures
     */
    private function erasedByEntry(string $chain, int $seq, string $slot, array $row, int $end, array &$erasures): bool
    {
        $id = $row['erased_by'];
        if (! is_string($id)) {
            return false;
        }
        if (! array_key_exists($id, $erasures)) {
            if (count($erasures) >= $this->limits->verifyPage) {
                $erasures = [];
            }
            $entry = $this->store->find($chain, $id);
            $body = $entry === null ? null : json_decode((string) $entry['body']);
            if (($body->seq ?? 0) > $end) {
                throw new MovedDuringRun("Audit chain [{$chain}] had values erased during the run.");
            }
            $erasures[$id] = ($body->event ?? null) === Eraser::ERASED && ($body->act ?? null) === Act::Maintenance->value ? $body : null;
        }
        $erasure = $erasures[$id];

        return $erasure !== null && $erasure->seq > $seq && Eraser::covers($erasure->payload->seqs->{PersonalValue::group($slot)} ?? null, $seq);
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
        if ($report->problem === self::CHAIN_MISSING && $this->store->head($report->chain) === null) {
            return;
        }
        $now = Text::time($this->clock->now());
        $fullAt = $before !== null && $this->keys->stateIsValid($report->chain, $before) ? $before->fullAt : null;
        $state = new VerifiedState($report->headSeq, $report->headHash, $now, $report->ok && $report->full ? $now : $fullAt, $report->problem, $report->problemSeq);
        $this->store->saveVerified($report->chain, $state->withMac($this->keys->state($report->chain, $state)));
    }
}
