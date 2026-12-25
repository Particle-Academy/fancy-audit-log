<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Listeners;

use FancyAuditLog\Actor;
use FancyAuditLog\Laravel\AuditLogManager;
use FancyAuditLog\Laravel\FailureReporter;
use FancyAuditLog\Laravel\PersonTypes;
use FancyAuditLog\Outcome;
use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Throwable;

/** @internal */
trait RecordsFacts
{
    /** @param array<string, string> $payload */
    private function record(string $name, ?Authenticatable $actor, ?Authenticatable $subject, array $payload, Outcome $outcome, ?string $guard = null): void
    {
        $app = Container::getInstance();
        try {
            // Asked for here and not in a constructor: a log that cannot be made must not stop a sign-in either.
            $people = $app->make(PersonTypes::class);
            $app->make(AuditLogManager::class)->fact($name, $actor === null ? Actor::unknown() : $people->actor($actor, $guard),
                $people->subject($subject, $guard), $payload, $outcome);
        } catch (Throwable $e) {
            // A full audit disk must not lock out the person who could fix it.
            $app->make(FailureReporter::class)->trouble($e);
        }
    }
}
