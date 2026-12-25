<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * Who did it, as the app's {@see ActorResolver} says. There is no way to pass
 * one to `audit()`: a payload or a tool call cannot name its own actor.
 */
final readonly class Actor
{
    public const PERSON = 'person';

    public const AGENT = 'agent';

    public const SYSTEM = 'system';

    public const UNKNOWN = 'unknown';

    /** Only ever what an agent acts on behalf of. */
    public const ACCOUNT = 'account';

    private function __construct(
        public string $kind,
        public ?string $id = null,
        public ?string $type = null,
        public ?string $name = null,
        public ?self $onBehalfOf = null,
        public ?string $reason = null,
    ) {}

    /** A signed-in person. `type` is the app's word for it, `user` unless there are several kinds. */
    public static function person(string $type, string|int $id, ?string $name = null): self
    {
        return new self(self::PERSON, (string) $id, $type, $name);
    }

    /** An authenticated agent, and the person or account it acts for. Without one it acts for `unknown`. */
    public static function agent(string $id, ?self $onBehalfOf = null): self
    {
        $for = $onBehalfOf ?? self::unknown();
        if (! in_array($for->kind, [self::PERSON, self::ACCOUNT, self::UNKNOWN], true)) {
            throw new AuditRefused('An agent acts on behalf of a person, an account or nobody known.');
        }

        return new self(self::AGENT, $id, onBehalfOf: $for);
    }

    /** An account or organisation, for {@see self::agent()} only. */
    public static function account(string|int $id): self
    {
        return new self(self::ACCOUNT, (string) $id);
    }

    /** A named job or command. */
    public static function system(string $name): self
    {
        return new self(self::SYSTEM, $name);
    }

    public static function unknown(?string $reason = null): self
    {
        return new self(self::UNKNOWN, reason: $reason);
    }

    public function isPerson(): bool
    {
        return $this->kind === self::PERSON;
    }

    /** The person this actor is, or acts for. */
    public function behind(): ?self
    {
        return $this->isPerson() ? $this : ($this->onBehalfOf?->isPerson() ? $this->onBehalfOf : null);
    }

    /** @internal */
    public function with(?string $id, ?string $name, ?self $onBehalfOf, ?string $reason): self
    {
        return new self($this->kind, $id, $this->type, $name, $onBehalfOf, $reason);
    }

    /**
     * The same actor, with the app's one word for each kind of person.
     *
     * @internal
     *
     * @param  callable(string): string  $typeOf
     */
    public function typed(callable $typeOf): self
    {
        return new self($this->kind, $this->id, $this->type === null ? null : $typeOf($this->type), $this->name, $this->onBehalfOf?->typed($typeOf), $this->reason);
    }
}
