<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** Says which tenant the current work is for. No answer (null or an empty string) puts the entry on the `unassigned` chain. */
interface TenantResolver
{
    public function resolve(): string|int|null;
}
