<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\Actor;
use FancyAuditLog\ActorResolver;
use Illuminate\Container\Container;

/** The default: Laravel's signed-in user, or `unknown`. A queued job or a command has no session, so it is `unknown` here. */
final readonly class GuardActorResolver implements ActorResolver
{
    public function __construct(private PersonTypes $people) {}

    public function resolve(): Actor
    {
        $app = Container::getInstance();
        if (! $app->bound('auth')) {
            return Actor::unknown();
        }
        $auth = $app->make('auth');
        $user = $auth->guard()->user();

        return $user === null ? Actor::unknown() : $this->people->actor($user, $auth->getDefaultDriver());
    }
}
