<?php

declare(strict_types=1);

namespace FancyAuditLog;

use Closure;
use stdClass;

/**
 * Gives waiting entries their number and hash, one chain at a time, in a
 * transaction of its own. The inbox is a table anybody with the database can
 * write to, so a row is sealed only when its keyed check is good.
 */
final class Sealer
{
    public const CHAIN_OPENED = 'audit_log.chain_opened';

    public const SYSTEM = 'fancy-audit-log';

    /** The row was not written by this package, or was changed since, or was written under a key that is no longer listed. */
    public const NOT_OURS = 'not_ours';

    /** The package writes its own entries straight to the chain. One in the inbox is not its own. */
    public const MAINTENANCE = 'maintenance';

    public const ALREADY_SEALED = 'already_sealed';

    private readonly ErasedPeople $erased;

    private int $depth = 0;

    /** @var array<string, list<string>> by chain */
    private array $refusals = [];

    /** @param (Closure(AuditException): void)|null $trouble told about refused rows, after the fact. Must not throw */
    public function __construct(
        private readonly Store $store,
        private readonly HeadKeys $keys,
        private readonly EntryBuilder $builder,
        private readonly Clock $clock,
        private readonly Limits $limits,
        private readonly ?Closure $trouble = null,
    ) {
        $this->erased = new ErasedPeople($store, $keys);
    }

    /**
     * Deals with one batch of waiting rows, and says how many.
     *
     * @param  array{string, string}|null  $leave  type and id of an erased person whose values the caller clears itself
     */
    public function seal(string $chain, #[\SensitiveParameter] ?array $leave = null): int
    {
        if ($this->store->head($chain) === null) {
            // A forged row must not open a chain, so the rows are looked at before it is opened.
            [$good, $refused] = $this->sift($chain);
            if (! $good) {
                return $refused;
            }
        }

        return $this->hold($chain, fn (ChainHead $head): int => $this->sealWaiting($head, $leave));
    }

    /**
     * Seals everything that waits, batch by batch, up to what waited at the start.
     *
     * @param  array{string, string}|null  $leave
     */
    public function sealAll(string $chain, #[\SensitiveParameter] ?array $leave = null): int
    {
        $left = $this->store->waitingInfo($chain)['count'];
        $done = 0;
        while ($left > 0 && ($now = $this->seal($chain, $leave)) > 0) {
            $done += $now;
            $left -= $now;
        }

        return $done;
    }

    /**
     * Holds the chain for `$work`, which may append to it. Refuses a chain
     * whose end fails its keyed check: adding an entry would write a valid
     * check value over the evidence.
     *
     * @template T
     *
     * @param  callable(ChainHead): T  $work
     * @return T
     */
    public function hold(string $chain, callable $work): mixed
    {
        $this->depth++;
        try {
            $result = $this->store->locked($chain, function (ChainHead $head, bool $created) use ($chain, $work): mixed {
                if ($this->depth === 1) {
                    // The store may run this again after a busy database rolled it back.
                    $this->refusals = [];
                }
                if (! $created && ! $this->keys->headIsValid($head)) {
                    throw ChainDamaged::head($chain);
                }
                if ($created && $chain !== Chains::PLATFORM) {
                    // Always this chain first and the platform chain second, so two openings cannot wait for each other.
                    $this->hold(Chains::PLATFORM, fn (ChainHead $platform) => $this->append($platform, self::CHAIN_OPENED, ['chain' => $chain]));
                }
                $result = $work($head);
                $head->mac = $this->keys->head($head);
                $this->store->saveHead($head);

                return $result;
            });
        } finally {
            $this->depth--;
        }
        if ($this->depth === 0) {
            $this->tell();
        }

        return $result;
    }

    /** Why a stored inbox row may not be sealed, or null when it may. */
    public function problemWith(#[\SensitiveParameter] array $row): ?string
    {
        $found = $this->examine($row);

        return is_string($found) ? $found : null;
    }

    /**
     * Inside {@see self::hold()}: adds one of the package's own entries.
     *
     * @param  array<string, mixed>  $payload
     * @return string its id
     */
    public function append(ChainHead $head, string $event, array $payload, ?string $id = null): string
    {
        $draft = $this->builder->build($id ?? EntryBuilder::newId(), $head->chain, Act::Maintenance, $event, null, [], Outcome::Succeeded,
            Actor::system(self::SYSTEM), Network::none(), $this->clock->now());
        // The package's own facts, not an app's payload: no redaction, and no size limit to lose them to.
        $draft->fields['payload'] = $payload;
        $this->add($head, $draft);

        return $draft->id;
    }

    /**
     * Inside {@see self::hold()}: clears values, and adds the entry that says so.
     *
     * @param  non-empty-list<array{seq: int, slot: string}>  $values
     */
    public function clear(ChainHead $head, array $values, ?string $pseudonym, ?string $requestId): void
    {
        $id = EntryBuilder::newId();
        $this->append($head, Eraser::ERASED, [
            'filedUnder' => Eraser::filedUnder($id, $pseudonym),
            'request' => $requestId,
            'seqs' => Eraser::covered($values),
            'values' => count($values),
        ], $id);
        if ($this->store->clear($head->chain, $values, $id, $pseudonym) < count($values)) {
            throw new AuditException('Rows of audit chain ['.Text::shown($head->chain).'] were changed in the database, so their values cannot be cleared. Run audit-log:verify.');
        }
    }

    /** @param array{string, string}|null $leave */
    private function sealWaiting(ChainHead $head, #[\SensitiveParameter] ?array $leave): int
    {
        $drafts = [];
        $people = [];
        $done = 0;
        foreach ($this->store->waiting($head->chain, $this->limits->sealBatch) as $row) {
            $draft = $this->examine($row);
            // Claimed by deleting it: a row another writer already sealed is not there to delete.
            if (is_string($draft)) {
                $done += $this->setAside($row, $draft) ? 1 : 0;
            } elseif ($this->store->claim((int) $row['position'])) {
                $done++;
                $drafts[$draft->id] = $draft;
                foreach ($draft->personal as $value) {
                    if ($value->personType !== null && $value->personId !== null && [$value->personType, $value->personId] !== $leave) {
                        $people[$value->personType."\x1F".$value->personId] = [$value->personType, $value->personId];
                    }
                }
            }
        }
        // Read while the chain is held, so that an erasure that begins now finds these entries itself.
        $erased = $this->erased->among($people);
        $late = [];
        foreach ($drafts as $draft) {
            $this->add($head, $draft);
            foreach ($draft->personal as $value) {
                $key = $value->personType."\x1F".$value->personId;
                if (isset($erased[$key]) && $draft->fields['at'] <= $erased[$key]['at']) {
                    $late[$key][] = ['seq' => $head->seq, 'slot' => $value->slot];
                }
            }
        }
        foreach ($late as $key => $values) {
            foreach (array_chunk($values, $this->limits->eraseBatch) as $part) {
                $this->clear($head, $part, $erased[$key]['pseudonym'], null);
            }
        }

        return $done;
    }

    /**
     * Refuses what must be refused in a chain that was never opened, until one row is good.
     *
     * @return array{bool, int} whether there is a good one, and how many were refused
     */
    private function sift(string $chain): array
    {
        $this->refusals = [];
        $refused = 0;
        do {
            $before = $refused;
            foreach ($this->store->waiting($chain, $this->limits->sealBatch) as $row) {
                $found = $this->examine($row);
                if (! is_string($found)) {
                    $this->tell();

                    return [true, $refused];
                }
                $refused += $this->setAside($row, $found) ? 1 : 0;
            }
        } while ($refused > $before);
        $this->tell();

        return [false, $refused];
    }

    /** @param array<string, mixed> $row */
    private function examine(#[\SensitiveParameter] array $row): Draft|string
    {
        if (! $this->keys->inboxIsValid($row)) {
            return self::NOT_OURS;
        }
        $draft = Draft::fromRow($row);

        return match (true) {
            $draft->fields['act'] === Act::Maintenance->value, str_starts_with(strtolower($draft->event()), EntryBuilder::RESERVED) => self::MAINTENANCE,
            $this->store->knows($draft->id) => self::ALREADY_SEALED,
            default => $draft,
        };
    }

    /**
     * False when somebody else dealt with it a moment ago: nobody holds a chain that has no row yet, so an entry that
     * another process has just sealed looks like a copy of itself.
     *
     * @param  array<string, mixed>  $row
     */
    private function setAside(#[\SensitiveParameter] array $row, string $problem): bool
    {
        if (! $this->store->refuse((int) $row['position'], $problem)) {
            return false;
        }
        $this->refusals[(string) $row['chain']][] = "inbox row {$row['position']} ({$problem})";

        return true;
    }

    private function tell(): void
    {
        [$refusals, $this->refusals] = [$this->refusals, []];
        foreach ($refusals as $chain => $rows) {
            $more = count($rows) > 10 ? ' and '.(count($rows) - 10).' more' : '';
            $this->trouble === null ?: ($this->trouble)(new AuditException('Audit chain ['.Text::shown((string) $chain).'] refused '.implode(', ', array_slice($rows, 0, 10)).$more
                .'. A refused row stays in the inbox and is not part of the log. See audit-log:verify and audit-log:resolve.'));
        }
    }

    private function add(ChainHead $head, Draft $draft): void
    {
        $row = Entry::seal($draft, $head->seq + 1, $head->hash, $this->clock->now(), $this->checkedApproval($head, $draft));
        $this->store->insert($row + ['mac' => $this->keys->entry($head->chain, $row['seq'], $row['hash'])], $draft->personal);
        $head->seq = $row['seq'];
        $head->hash = $row['hash'];
    }

    /**
     * Whether the approval an action names is one: by a person, in this chain,
     * already sealed (so earlier), for the same event and subject. A bad link
     * is recorded as rejected and never costs the entry.
     *
     * @return array{id: string|null, status: string, reason: string|null}|null
     */
    private function checkedApproval(ChainHead $head, Draft $draft): ?array
    {
        $id = $draft->fields['approval'] ?? null;
        if ($id === null) {
            return null;
        }
        if (! EntryBuilder::isId($id)) {
            return ['id' => null, 'reason' => 'malformed', 'status' => 'rejected'];
        }
        $row = $this->store->find($head->chain, $id);
        $reason = $row === null ? 'not_found' : $this->approvalProblem($head, $draft, $id, $row);

        return ['id' => $id, 'reason' => $reason, 'status' => $reason === null ? 'verified' : 'rejected'];
    }

    /** @param array<string, mixed> $row */
    private function approvalProblem(ChainHead $head, Draft $draft, string $id, array $row): ?string
    {
        $approval = Entry::known((string) $row['body']);
        // The row is read from the database, so it must first prove that this package sealed it at that place, and
        // that the place was not pruned. An entry sealed under a key that is no longer listed proves nothing.
        if ($approval === null || [$approval->chain, $approval->id, $approval->seq] !== [$head->chain, $id, (int) $row['seq']]
            || $approval->seq > $head->seq || $approval->seq <= $head->prunedSeq
            || Entry::hash((string) $row['prev_hash'], (string) $row['body']) !== $row['hash']
            || ! $this->keys->entryIsValid($head->chain, $approval->seq, (string) $row['hash'], (string) ($row['mac'] ?? ''))) {
            return 'not_verifiable';
        }

        return match (true) {
            $approval->act !== Act::Approval->value => 'not_an_approval',
            $approval->actor->kind !== Actor::PERSON => 'not_a_person',
            $approval->outcome !== Outcome::Succeeded->value => 'not_given',
            $approval->event !== $draft->event() => 'other_event',
            ! $this->sameSubject($draft, $approval) => 'other_subject',
            default => null,
        };
    }

    private function sameSubject(Draft $draft, stdClass $approval): bool
    {
        $mine = $draft->fields['subject'] === null ? null : (object) $draft->fields['subject'];
        $theirs = $approval->subject;
        if ($mine === null || $theirs === null) {
            return $mine === $theirs;
        }
        if ($mine->id === Redactor::REDACTED) {
            // Two different ids can both have become this.
            return false;
        }
        if ($mine->type !== $theirs->type || $mine->id !== $theirs->id) {
            return false;
        }
        if ($theirs->digest === null) {
            return $mine->digest === null && $mine->id !== null;
        }
        // Two digests of one person differ by their salt, so the people themselves are compared; theirs only when it
        // is still the one the approval was sealed with.
        $person = array_find($draft->personal, static fn (PersonalValue $p): bool => $p->slot === PersonalValue::SUBJECT);
        $row = array_find($this->store->personalAt($approval->chain, [$approval->seq]), static fn (array $p): bool => $p['slot'] === PersonalValue::SUBJECT);
        if ($person === null || $person->personId === Redactor::REDACTED || $row === null || $row['value'] === null || $row['salt'] === null
            || ! hash_equals($theirs->digest, PersonalValue::digest(PersonalValue::SUBJECT, (string) $row['value'], (string) $row['salt']))) {
            return false;
        }
        $them = json_decode((string) $row['value']);

        return [$them->type, $them->id] === [$person->personType, $person->personId];
    }
}
