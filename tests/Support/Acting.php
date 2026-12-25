<?php

declare(strict_types=1);

namespace FancyAuditLog\Tests\Support;

use FancyAuditLog\Actor;
use FancyAuditLog\ActorResolver;
use FancyAuditLog\AuditReadPolicy;
use FancyAuditLog\TenantResolver;
use RuntimeException;

/** The app's own answers, set by a test: who acts, for which tenant, and who may read. */
final class Acting implements ActorResolver, AuditReadPolicy
{
    public ?Actor $actor = null;

    public string|int|null $tenant = '42';

    public bool $actorThrows = false;

    public bool $tenantThrows = false;

    /** @var list<string> */
    public array $readable = [];

    public bool $across = false;

    public ?Actor $asked = null;

    public function resolve(): Actor
    {
        return $this->actorThrows ? throw new RuntimeException('no session store') : ($this->actor ?? Actor::unknown());
    }

    public function tenants(): TenantResolver
    {
        return new class($this) implements TenantResolver
        {
            public function __construct(private Acting $acting) {}

            public function resolve(): string|int|null
            {
                return $this->acting->tenantThrows ? throw new RuntimeException('no tenant store') : $this->acting->tenant;
            }
        };
    }

    public function canReadTenant(Actor $reader, string $tenant): bool
    {
        $this->asked = $reader;

        return in_array($tenant, $this->readable, true);
    }

    public function canReadAcrossTenants(Actor $reader): bool
    {
        $this->asked = $reader;

        return $this->across;
    }
}
