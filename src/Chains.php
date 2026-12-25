<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** The names of chains. A tenant's always starts with `t:`, so no tenant id can spell one of the package's own. */
final class Chains
{
    public const PLATFORM = 'platform';

    public const UNASSIGNED = 'unassigned';

    private const TENANT = 't:';

    /** Fits the chain column with its prefix. */
    private const MAX_TENANT = 191;

    public static function tenant(string|int $tenant): string
    {
        $tenant = (string) $tenant;
        if ($tenant === '' || $tenant !== trim($tenant) || Text::plain($tenant) !== $tenant || mb_strlen($tenant, 'UTF-8') > self::MAX_TENANT) {
            throw new AuditRefused('A tenant id is 1 to '.self::MAX_TENANT.' characters of valid text, with no space at either end. An empty one never means every tenant.');
        }

        return self::TENANT.$tenant;
    }

    /** The tenant id a chain belongs to, or null for the package's own chains. */
    public static function tenantOf(string $chain): ?string
    {
        return str_starts_with($chain, self::TENANT) ? substr($chain, strlen(self::TENANT)) : null;
    }
}
