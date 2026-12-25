<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * Who may read the log. `$reader` is what the {@see ActorResolver} says about
 * the current request. Permission for one tenant never implies the second
 * method, which also guards the `unassigned` chain: nobody knows whose
 * entries those are.
 */
interface AuditReadPolicy
{
    public function canReadTenant(Actor $reader, string $tenant): bool;

    public function canReadAcrossTenants(Actor $reader): bool;
}
