<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** The default policy: nobody reads until the app says who may. */
final class DenyReads implements AuditReadPolicy
{
    public function canReadTenant(Actor $reader, string $tenant): bool
    {
        return false;
    }

    public function canReadAcrossTenants(Actor $reader): bool
    {
        return false;
    }
}
