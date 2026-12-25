<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\Erasure;
use FancyAuditLog\Outcome;
use FancyAuditLog\Subject;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Facade;

/**
 * @method static \FancyAuditLog\AuditQuery forTenant(string|int|null $tenant)
 * @method static \FancyAuditLog\AuditQuery unassigned()
 * @method static \FancyAuditLog\AuditQuery acrossTenants()
 *
 * @see AuditLogManager
 */
final class AuditLog extends Facade
{
    // Written out, and not left to __callStatic, so that no stack trace holds a payload or a person's id.

    /**
     * @param  array<array-key, mixed>  $payload
     * @param  array<array-key, Subject|Model>  $whose  the person a payload value is about, by its path
     */
    public static function audit(string $event, Subject|Model|null $subject = null, #[\SensitiveParameter] array $payload = [], Outcome|string $outcome = Outcome::Succeeded, ?string $approval = null, #[\SensitiveParameter] array $whose = []): ?string
    {
        return self::manager()->audit($event, $subject, $payload, $outcome, $approval, $whose);
    }

    /**
     * @param  array<array-key, mixed>  $payload
     * @param  array<array-key, Subject|Model>  $whose  the person a payload value is about, by its path
     */
    public static function approve(string $event, Subject|Model|null $subject = null, #[\SensitiveParameter] array $payload = [], #[\SensitiveParameter] array $whose = []): ?string
    {
        return self::manager()->approve($event, $subject, $payload, $whose);
    }

    /**
     * @param  array<array-key, mixed>  $payload
     * @param  array<array-key, Subject|Model>  $whose  the person a payload value is about, by its path
     */
    public static function correct(string $entryId, #[\SensitiveParameter] array $payload, #[\SensitiveParameter] array $whose = []): ?string
    {
        return self::manager()->correct($entryId, $payload, $whose);
    }

    /** @throws \FancyAuditLog\ErasureIncomplete when any chain could not be cleared */
    public static function erasePerson(string $type, #[\SensitiveParameter] string|int $id, ?string $requestId = null): Erasure
    {
        return self::manager()->erasePerson($type, $id, $requestId);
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
