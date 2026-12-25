<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\Act;
use FancyAuditLog\Actor;
use FancyAuditLog\ActorResolver;
use FancyAuditLog\AuditException;
use FancyAuditLog\AuditQuery;
use FancyAuditLog\AuditRefused;
use FancyAuditLog\AuditWriteFailed;
use FancyAuditLog\Chains;
use FancyAuditLog\Clock;
use FancyAuditLog\Draft;
use FancyAuditLog\Entry;
use FancyAuditLog\EntryBuilder;
use FancyAuditLog\Eraser;
use FancyAuditLog\Erasure;
use FancyAuditLog\HeadKeys;
use FancyAuditLog\InvalidAuditConfiguration;
use FancyAuditLog\Outcome;
use FancyAuditLog\Owners;
use FancyAuditLog\PersonalValue;
use FancyAuditLog\Reader;
use FancyAuditLog\RedactionRuleFailed;
use FancyAuditLog\Redactor;
use FancyAuditLog\StoreFailed;
use FancyAuditLog\Subject;
use FancyAuditLog\TenantResolver;
use Illuminate\Container\Container;
use Illuminate\Database\Eloquent\Model;
use Throwable;

/**
 * What the `AuditLog` facade does. There is no way to pass an actor, a tenant,
 * an address or a time, and there is no update and no delete.
 */
final class AuditLogManager
{
    public function __construct(
        private readonly DatabaseStore $store,
        private readonly HeadKeys $keys,
        private readonly EntryBuilder $builder,
        private readonly Writer $writer,
        private readonly EventSettings $settings,
        private readonly FailureReporter $reporter,
        private readonly PersonTypes $people,
        private readonly RequestNetwork $network,
        private readonly Clock $clock,
        /** The one tenant of an app without tenants, or null. */
        private readonly ?string $singleTenant,
    ) {}

    /**
     * Records an action.
     *
     * @param  array<array-key, mixed>  $payload  arrays, strings, numbers, booleans and null
     * @param  string|null  $approval  the id `approve()` returned, when a person approved this first
     * @param  array<array-key, Subject|Model>  $whose  the person a payload value is about, by its path such as `customer.email`
     * @return string|null the entry's id, or null when it was not saved and the event is set to `report`
     */
    public function audit(string $event, Subject|Model|null $subject = null, #[\SensitiveParameter] array $payload = [], Outcome|string $outcome = Outcome::Succeeded, ?string $approval = null, #[\SensitiveParameter] array $whose = []): ?string
    {
        return $this->record(Act::Action, $event, $subject, $payload, $outcome, approval: $approval, whose: $whose);
    }

    /**
     * Records that a person approved something. Refused, and recorded as
     * refused, when the actor resolver does not say it is a person.
     *
     * @param  array<array-key, mixed>  $payload
     * @param  array<array-key, Subject|Model>  $whose
     */
    public function approve(string $event, Subject|Model|null $subject = null, #[\SensitiveParameter] array $payload = [], #[\SensitiveParameter] array $whose = []): ?string
    {
        $actor = $this->actor();
        if (! $actor->isPerson()) {
            // Kept apart from the caller's transaction, which this exception will probably roll back.
            $this->record(Act::Approval, $event, $subject, $payload, Outcome::Refused, $actor, onRollback: EventSettings::KEEP, onFailure: EventSettings::REPORT, whose: $whose);
            throw new AuditRefused("Only a person can approve. The current actor is of kind [{$actor->kind}].");
        }

        return $this->record(Act::Approval, $event, $subject, $payload, Outcome::Succeeded, $actor, whose: $whose);
    }

    /**
     * Adds a correction of an earlier entry of the current tenant. The entry
     * itself never changes.
     *
     * @param  array<array-key, mixed>  $payload
     * @param  array<array-key, Subject|Model>  $whose
     */
    public function correct(string $entryId, #[\SensitiveParameter] array $payload, #[\SensitiveParameter] array $whose = []): ?string
    {
        $chain = $this->chain();
        [$fields, $personId] = EntryBuilder::isId($entryId) ? StoreFailed::guard('looking for the entry to correct', fn (): array => $this->original($chain, $entryId)) : [null, null];
        if ($fields === null) {
            throw new AuditRefused('There is no such entry in the current tenant\'s audit log.');
        }
        if ($fields->act === Act::Maintenance->value) {
            throw new AuditRefused('An entry the audit log wrote about itself cannot be corrected.');
        }
        $subject = match (true) {
            $fields->subject === null => null,
            $fields->subject->digest === null && $fields->subject->id !== null => Subject::of($fields->subject->type, $fields->subject->id),
            $personId !== null => Subject::of($fields->subject->type, $personId),
            default => Subject::erased($fields->subject->type),
        };

        // A correction of a correction is one more correction of the original.
        $first = $fields->corrects ?? $entryId;
        $owned = StoreFailed::guard('looking for the entry to correct', fn (): array => $this->ownedPaths($chain, $first, $fields));

        return $this->record(Act::Correction, $fields->event, $subject, $payload, Outcome::Succeeded, corrects: $first, chain: $chain, whose: $whose, owned: $owned);
    }

    /** Starts a read of one tenant. */
    public function forTenant(string|int|null $tenant): AuditQuery
    {
        return Container::getInstance()->make(Reader::class)->forTenant($this->actor(), $tenant);
    }

    /** Starts a read of the entries no tenant could be found for. */
    public function unassigned(): AuditQuery
    {
        return Container::getInstance()->make(Reader::class)->unassigned($this->actor());
    }

    /** Starts a read across every tenant. */
    public function acrossTenants(): AuditQuery
    {
        return Container::getInstance()->make(Reader::class)->acrossTenants($this->actor());
    }

    /**
     * Clears a person's values from every chain, for an app without
     * particle-academy/fancy-compliance. Safe to repeat.
     *
     * @throws \FancyAuditLog\ErasureIncomplete when any chain could not be cleared
     */
    public function erasePerson(string $type, #[\SensitiveParameter] string|int $id, ?string $requestId = null): Erasure
    {
        $type = StoreFailed::guard('looking for a kind of person', fn (): string => $this->people->known($type, $this->store));

        return Container::getInstance()->make(Eraser::class)->erase($type, (string) $id, requestId: $requestId);
    }

    /**
     * An entry from a listener: a fact the server knows, with the actor taken
     * from the event. Kept through a rollback, and never able to stop a sign-in.
     *
     * @internal
     *
     * @param  array<string, mixed>  $payload
     */
    public function fact(string $event, Actor $actor, ?Subject $subject, array $payload, Outcome $outcome): void
    {
        $this->record(Act::Action, $event, $subject, $payload, $outcome, $actor, onRollback: EventSettings::KEEP, onFailure: EventSettings::REPORT);
    }

    /**
     * @param  array<array-key, mixed>  $payload
     * @param  array<array-key, Subject|Model>  $whose
     * @param  list<string>  $owned  paths whose values belonged to a named person in the entry that is corrected
     */
    private function record(
        Act $act,
        string $event,
        Subject|Model|null $subject,
        #[\SensitiveParameter] array $payload,
        Outcome|string $outcome,
        ?Actor $actor = null,
        ?string $approval = null,
        ?string $corrects = null,
        ?string $chain = null,
        ?string $onRollback = null,
        ?string $onFailure = null,
        #[\SensitiveParameter] array $whose = [],
        array $owned = [],
    ): ?string {
        $onRollback ??= $this->settings->onRollback($event);
        $onFailure ??= $this->settings->onFailure($event);
        $id = EntryBuilder::newId();
        try {
            $this->writer->assertPossible($event, $onRollback, $onFailure);
            $draft = $this->builder->build($id, $chain ?? $this->chain(), $act, $event, $this->people->subject($subject), $payload, Outcome::of($outcome),
                $actor ?? $this->actor(), $this->network->current(), $this->clock->now(), $approval, $corrects,
                array_map(fn (mixed $person): mixed => $person instanceof Subject || $person instanceof Model
                    ? $this->people->subject($person) ?? throw new AuditRefused('The owner of a payload value is of a kind this log cannot name. See fancy-audit-log.person_types.') : $person, $whose));
            $lost = Owners::lost($draft->fields, $owned);
            if ($lost !== null) {
                throw new AuditRefused('The value at ['.Redactor::shown($lost).'] was recorded as belonging to a person. Say whose the new one is: name its owner in `whose`.');
            }
            if ($draft->ruleFailure !== null) {
                $this->reporter->trouble(new RedactionRuleFailed("The redaction rule threw {$draft->ruleFailure}, so the payload of audit entry {$id} was replaced."));
            }
            $this->writer->write($draft, $onRollback);

            return $id;
        } catch (InvalidAuditConfiguration $e) {
            throw $e;
        } catch (Throwable $e) {
            if ($e instanceof AuditRefused && $onFailure === EventSettings::FAIL) {
                throw $e;
            }
            $failed = AuditWriteFailed::because($id, EntryBuilder::nameable($event), $e);
        }
        if ($onFailure === EventSettings::FAIL) {
            throw $failed;
        }
        $this->reporter->notSaved($failed);

        return null;
    }

    /** Who is acting. Whatever goes wrong here must not cost the entry. */
    private function actor(): Actor
    {
        try {
            return $this->builder->actor(Container::getInstance()->make(ActorResolver::class)->resolve()->typed($this->people->canonical(...)));
        } catch (InvalidAuditConfiguration $e) {
            throw $e;
        } catch (Throwable $e) {
            $this->reporter->trouble($e);

            return Actor::unknown('resolver_failed');
        }
    }

    private function chain(): string
    {
        if ($this->singleTenant !== null) {
            return Chains::tenant($this->singleTenant);
        }
        try {
            $tenant = Container::getInstance()->make(TenantResolver::class)->resolve();

            return $tenant === null || $tenant === '' ? Chains::UNASSIGNED : Chains::tenant($tenant);
        } catch (Throwable $e) {
            $this->reporter->trouble($e);

            return Chains::UNASSIGNED;
        }
    }

    /**
     * The payload paths that had a named owner in an entry, in the one it corrects, or in any other correction of that.
     *
     * @return list<string>
     */
    private function ownedPaths(string $chain, string $first, object $fields): array
    {
        $owned = Owners::paths($fields);
        foreach ([$first, ...$this->store->correctionsOf($chain, $first, PHP_INT_MAX)] as $id) {
            $row = $this->store->find($chain, $id);
            $body = $row === null ? null : Entry::known((string) $row['body']);
            $owned = [...$owned, ...($body === null ? [] : Owners::paths($body))];
        }

        return array_values(array_unique($owned));
    }

    /**
     * An entry's fields, sealed or still waiting, and the person its subject names.
     *
     * @return array{object|null, string|null}
     */
    private function original(string $chain, string $id): array
    {
        $row = $this->store->find($chain, $id);
        if ($row !== null) {
            $body = Entry::known((string) $row['body']) ?? throw new AuditException('That audit entry was changed in the database and cannot be read. Run audit-log:verify.');
            $subject = array_find($this->store->personalAt($chain, [(int) $row['seq']]), static fn (array $p): bool => $p['slot'] === PersonalValue::SUBJECT);

            return [$body, $subject === null || $subject['value'] === null ? null : (string) $subject['person_id']];
        }
        // Written a moment ago in this very transaction, perhaps.
        $row = $this->store->findWaiting($chain, $id);
        $draft = $row !== null && $this->keys->inboxIsValid($row) ? Draft::fromRow($row) : null;
        $subject = $draft === null ? null : array_find($draft->personal, static fn (PersonalValue $p): bool => $p->slot === PersonalValue::SUBJECT);

        return [$draft === null ? null : (object) $draft->fields, $subject?->personId];
    }
}
