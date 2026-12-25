<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\Actor;
use FancyAuditLog\ActorResolver;
use Illuminate\Contracts\Container\Container;

/** The default: Laravel's signed-in user, or `unknown`. A queued job or a command has no session, so it is `unknown` here. */
final readonly class GuardActorResolver implements ActorResolver
{
    public function __construct(private Container $app, private PersonTypes $people) {}

    public function resolve(): Actor
    {
        $user = $this->app->bound('auth') ? $this->app->make('auth')->guard()->user() : null;

        return $user === null ? Actor::unknown() : $this->people->actor($user);
    }
}
