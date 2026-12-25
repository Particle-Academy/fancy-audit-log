<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** @internal what a read asks the store for */
final readonly class Criteria
{
    public function __construct(
        /** One chain, or null for every chain. Only {@see Reader::acrossTenants()} makes it null. */
        public ?string $chain,
        public ?string $event = null,
        public ?string $act = null,
        public ?string $outcome = null,
        public ?string $actorKind = null,
        public ?string $actorId = null,
        /** @var array{string, string}|null type and id of a person, looked up beside the chain */
        public ?array $actorPerson = null,
        /** @var array{string, string|null}|null */
        public ?array $subject = null,
        public ?string $from = null,
        public ?string $until = null,
        /** Entries before this `seq`, for one chain. */
        public ?int $beforeSeq = null,
        /** @var array{string, string}|null entries before this time and id, across chains */
        public ?array $beforeAt = null,
    ) {}

    public function with(mixed ...$changes): self
    {
        return new self(...[...get_object_vars($this), ...$changes]);
    }
}
