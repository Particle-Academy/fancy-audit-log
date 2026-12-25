<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\TenantResolver;

/** The default: no answer, so entries go to the `unassigned` chain until the app binds its own. */
final class NoTenantResolver implements TenantResolver
{
    public function resolve(): null
    {
        return null;
    }
}
