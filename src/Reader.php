<?php

declare(strict_types=1);

namespace FancyAuditLog;

use Closure;

/**
 * The only way into the log. A read starts by saying whose entries it wants,
 * and the app's policy answers before a query exists.
 */
final class Reader
{
    private const CONFIGURE = 'Bind your own FancyAuditLog\AuditReadPolicy to say who may read the audit log; the default lets nobody.';

    public function __construct(
        private readonly Store $store,
        private readonly AuditReadPolicy $policy,
        private readonly HeadKeys $keys,
        private readonly Clock $clock,
        private readonly Limits $limits,
        /** @var (Closure(string): string)|null the app's one word for each kind of person */
        private readonly ?Closure $typeOf = null,
    ) {}

    /** One tenant's entries. A null or empty tenant is refused: it never means all of them. */
    public function forTenant(Actor $reader, string|int|null $tenant): AuditQuery
    {
        $chain = Chains::tenant($tenant ?? '');
        if (! $this->policy->canReadTenant($reader, (string) $tenant)) {
            throw new AuditReadDenied('The audit read policy does not allow this reader to read this tenant. '.self::CONFIGURE);
        }

        return $this->query($chain);
    }

    /** Entries the tenant resolver could not place. Whose they are is not known, so this needs the wider permission. */
    public function unassigned(Actor $reader): AuditQuery
    {
        $this->assertAcross($reader);

        return $this->query(Chains::UNASSIGNED);
    }

    /** Every chain, the package's own `platform` chain included. */
    public function acrossTenants(Actor $reader): AuditQuery
    {
        $this->assertAcross($reader);

        return $this->query(null);
    }

    private function assertAcross(Actor $reader): void
    {
        if (! $this->policy->canReadAcrossTenants($reader)) {
            throw new AuditReadDenied('The audit read policy does not allow this reader to read across tenants. '.self::CONFIGURE);
        }
    }

    private function query(?string $chain): AuditQuery
    {
        return new AuditQuery($this->store, new Presenter($this->store, $this->limits->corrections), $this->limits, new Criteria($chain),
            fn (): VerificationStatus => VerificationStatus::of($chain === null ? null : $this->store->head($chain), $this->keys, $this->clock->now(), $this->limits->staleDays), typeOf: $this->typeOf);
    }
}
