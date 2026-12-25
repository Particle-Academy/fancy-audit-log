<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\Outcome;
use FancyAuditLog\Subject;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Facade;

/**
 * @method static \FancyAuditLog\AuditQuery forTenant(string|int|null $tenant)
 * @method static \FancyAuditLog\AuditQuery unassigned()
 * @method static \FancyAuditLog\AuditQuery acrossTenants()
 * @method static \FancyAuditLog\Erasure erasePerson(string $type, string|int $id, string|null $requestId = null)
 *
 * @see AuditLogManager
 */
final class AuditLog extends Facade
{
    // Written out, and not left to __callStatic, so that no stack trace holds a payload.

    /** @param array<array-key, mixed> $payload */
    public static function audit(string $event, Subject|Model|null $subject = null, #[\SensitiveParameter] array $payload = [], Outcome|string $outcome = Outcome::Succeeded, ?string $approval = null): ?string
    {
        return self::manager()->audit($event, $subject, $payload, $outcome, $approval);
    }

    /** @param array<array-key, mixed> $payload */
    public static function approve(string $event, Subject|Model|null $subject = null, #[\SensitiveParameter] array $payload = []): ?string
    {
        return self::manager()->approve($event, $subject, $payload);
    }

    /** @param array<array-key, mixed> $payload */
    public static function correct(string $entryId, #[\SensitiveParameter] array $payload): ?string
    {
        return self::manager()->correct($entryId, $payload);
    }

    private static function manager(): AuditLogManager
    {
        return self::getFacadeRoot();
    }

    protected static function getFacadeAccessor(): string
    {
        return AuditLogManager::class;
    }
}
