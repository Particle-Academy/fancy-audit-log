<?php

declare(strict_types=1);

namespace FancyAuditLog;

use stdClass;

/** Gives waiting entries their number and hash, one chain at a time, in a transaction of its own. */
final class Sealer
{
    public const CHAIN_OPENED = 'audit_log.chain_opened';

    public const SYSTEM = 'fancy-audit-log';

    public function __construct(
        private readonly Store $store,
        private readonly HeadKeys $keys,
        private readonly EntryBuilder $builder,
        private readonly Clock $clock,
        private readonly Limits $limits,
    ) {}

    /** Seals one batch of waiting entries and says how many. */
    public function seal(string $chain): int
    {
        return $this->hold($chain, fn (ChainHead $head): int => $this->sealWaiting($head));
    }

    /** Seals everything that waits, batch by batch, up to what waited at the start. */
    public function sealAll(string $chain): int
    {
        $left = $this->store->waitingInfo($chain)['count'];
        $sealed = 0;
        while ($left > 0 && ($now = $this->seal($chain)) > 0) {
            $sealed += $now;
            $left -= $now;
        }

        return $sealed;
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
        return $this->store->locked($chain, function (ChainHead $head, bool $created) use ($chain, $work): mixed {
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
    }

    /** Inside {@see self::hold()}: seals one batch. */
    public function sealWaiting(ChainHead $head): int
    {
        $sealed = 0;
        foreach ($this->store->waiting($head->chain, $this->limits->sealBatch) as $draft) {
            // Claimed by deleting it: a row another writer already sealed is not there to delete.
            if ($this->store->claim($draft)) {
                $this->add($head, $draft);
                $sealed++;
            }
        }

        return $sealed;
    }

    /**
     * Inside {@see self::hold()}: adds one of the package's own entries.
     *
     * @param  array<string, mixed>  $payload
     * @return string its id
     */
    public function append(ChainHead $head, string $event, array $payload): string
    {
        $draft = $this->builder->build(EntryBuilder::newId(), $head->chain, Act::Maintenance, $event, null, [], Outcome::Succeeded,
            Actor::system(self::SYSTEM), Network::none(), $this->clock->now());
        // The package's own facts, not an app's payload: no redaction, and no size limit to lose them to.
        $draft->fields['payload'] = $payload;
        $this->add($head, $draft);

        return $draft->id;
    }

    private function add(ChainHead $head, Draft $draft): void
    {
        $row = Entry::seal($draft, $head->seq + 1, $head->hash, $this->clock->now(), $this->checkedApproval($draft));
        $this->store->insert($row, $draft->personal);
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
    private function checkedApproval(Draft $draft): ?array
    {
        $id = $draft->fields['approval'] ?? null;
        if ($id === null) {
            return null;
        }
        if (! EntryBuilder::isId($id)) {
            return ['id' => null, 'reason' => 'malformed', 'status' => 'rejected'];
        }
        $row = $this->store->find($draft->chain, $id);
        $reason = $row === null ? 'not_found' : $this->approvalProblem($draft, $row, Entry::decode((string) $row['body']));

        return ['id' => $id, 'reason' => $reason, 'status' => $reason === null ? 'verified' : 'rejected'];
    }

    /** @param array<string, mixed> $row */
    private function approvalProblem(Draft $draft, array $row, stdClass $approval): ?string
    {
        return match (true) {
            $approval->act !== Act::Approval->value => 'not_an_approval',
            $approval->actor->kind !== Actor::PERSON => 'not_a_person',
            $approval->outcome !== Outcome::Succeeded->value => 'not_given',
            $approval->event !== $draft->event() => 'other_event',
            ! $this->sameSubject($draft, (int) $row['seq'], $approval) => 'other_subject',
            default => null,
        };
    }

    private function sameSubject(Draft $draft, int $seq, stdClass $approval): bool
    {
        $mine = $draft->fields['subject'] === null ? null : (object) $draft->fields['subject'];
        $theirs = $approval->subject;
        if ($mine === null || $theirs === null) {
            return $mine === $theirs;
        }
        if ($mine->type !== $theirs->type || $mine->id !== $theirs->id) {
            return false;
        }
        if ($theirs->digest === null) {
            return $mine->digest === null && $mine->id !== null;
        }
        // Two digests of one person differ by their salt, so the people themselves are compared.
        $person = array_find($draft->personal, static fn (PersonalValue $p): bool => $p->slot === PersonalValue::SUBJECT);
        $row = array_find($this->store->personal($draft->chain, $seq, $seq), static fn (array $p): bool => $p['slot'] === PersonalValue::SUBJECT);

        return $person !== null && $row !== null && $row['value'] !== null
            && [$row['person_type'], $row['person_id']] === [$person->personType, $person->personId];
    }
}
