<?php

declare(strict_types=1);

namespace FancyAuditLog;

use Closure;
use DateTimeInterface;
use DateTimeImmutable;

/** A read that the policy has allowed. Each filter returns a new query, and no filter can widen the chain. */
final readonly class AuditQuery
{
    /**
     * @internal start one with forTenant(), unassigned() or acrossTenants()
     *
     * @param  Closure(): VerificationStatus  $verification
     * @param  (Closure(string): string)|null  $typeOf
     */
    public function __construct(
        private Store $store,
        private Presenter $presenter,
        private Limits $limits,
        private Criteria $criteria,
        private Closure $verification,
        private ?int $size = null,
        private ?Closure $typeOf = null,
    ) {}

    public function event(string $event): self
    {
        return $this->with(event: $event);
    }

    public function act(Act|string $act): self
    {
        $act = $act instanceof Act ? $act : (Act::tryFrom($act) ?? throw new AuditRefused('An act is one of: action, approval, correction, maintenance.'));

        return $this->with(act: $act->value);
    }

    public function outcome(Outcome|string $outcome): self
    {
        return $this->with(outcome: Outcome::of($outcome)->value);
    }

    /** By who did it. A person is found beside the chain, so an erased one is not found by their id. */
    public function actor(Actor $actor): self
    {
        $actor = $this->typeOf === null ? $actor : $actor->typed($this->typeOf);

        return $actor->isPerson()
            ? $this->with(actorKind: $actor->kind, actorId: null, actorPerson: [(string) $actor->type, (string) $actor->id])
            : $this->with(actorKind: $actor->kind, actorId: $actor->id, actorPerson: null);
    }

    public function actorKind(string $kind): self
    {
        if (! in_array($kind, [Actor::PERSON, Actor::AGENT, Actor::SYSTEM, Actor::UNKNOWN], true)) {
            throw new AuditRefused('An actor kind is one of: person, agent, system, unknown.');
        }

        return $this->with(actorKind: $kind, actorId: null, actorPerson: null);
    }

    public function subject(string $type, #[\SensitiveParameter] string|int|null $id = null): self
    {
        return $this->with(subject: [$this->typeOf === null ? $type : ($this->typeOf)($type), $id === null ? null : (string) $id]);
    }

    /** From this moment on, by when `audit()` was called. */
    public function from(DateTimeInterface $at): self
    {
        return $this->with(from: Text::time(DateTimeImmutable::createFromInterface($at)));
    }

    /** Before this moment. */
    public function until(DateTimeInterface $at): self
    {
        return $this->with(until: Text::time(DateTimeImmutable::createFromInterface($at)));
    }

    /** Entries on a page, up to the configured maximum. */
    public function perPage(int $size): self
    {
        if ($size < 1) {
            throw new AuditRefused('A page holds at least 1 entry.');
        }

        return new self($this->store, $this->presenter, $this->limits, $this->criteria, $this->verification, min($size, $this->limits->pageMax), $this->typeOf);
    }

    /** One page, newest first. `$cursor` is the previous page's `nextCursor`. */
    public function page(?string $cursor = null): AuditPage
    {
        return StoreFailed::guard('reading', fn (): AuditPage => $this->read($cursor));
    }

    private function read(?string $cursor): AuditPage
    {
        $size = $this->size ?? $this->limits->page;
        $rows = $this->store->search($cursor === null ? $this->criteria : $this->after($cursor), $size + 1);
        $more = count($rows) > $size;
        $rows = array_slice($rows, 0, $size);
        $last = $rows === [] ? null : $rows[array_key_last($rows)];
        $next = ! $more || $last === null ? null : ($this->criteria->chain === null ? $last['at'].'_'.$last['id'] : (string) $last['seq']);

        return new AuditPage($this->presenter->present($rows), $next);
    }

    /** One entry of this chain, or null. */
    public function find(string $id): ?array
    {
        return StoreFailed::guard('reading', function () use ($id): ?array {
            $row = $this->criteria->chain === null || ! EntryBuilder::isId($id) ? null : $this->store->find($this->criteria->chain, $id);

            return $row === null ? null : $this->presenter->present([$row])[0];
        });
    }

    /** What may be said about this chain. Verification is per chain, so there is no answer across tenants. */
    public function verification(): VerificationStatus
    {
        if ($this->criteria->chain === null) {
            throw new AuditRefused('Each chain is verified on its own. Ask for one tenant, or use the report of audit-log:verify.');
        }

        return StoreFailed::guard('reading', $this->verification);
    }

    private function after(string $cursor): Criteria
    {
        if ($this->criteria->chain !== null && preg_match('/^[1-9][0-9]{0,17}\z/', $cursor) === 1) {
            return $this->criteria->with(beforeSeq: (int) $cursor);
        }
        // Numbers of two chains cannot be compared, so across chains the cursor is a time and an id.
        if ($this->criteria->chain === null && preg_match('/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z)_([0-9a-f]{32})\z/', $cursor, $m) === 1) {
            return $this->criteria->with(beforeAt: [$m[1], $m[2]]);
        }
        throw new AuditRefused('That is not a cursor of this query.');
    }

    private function with(mixed ...$changes): self
    {
        return new self($this->store, $this->presenter, $this->limits, $this->criteria->with(...$changes), $this->verification, $this->size, $this->typeOf);
    }
}
