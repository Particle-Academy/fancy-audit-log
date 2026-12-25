<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * Says who is acting right now, from the app's own authentication. Called once
 * per entry, at the time of the call. If it throws, the entry is still written,
 * as `unknown` with the reason `resolver_failed`, and the error is reported.
 *
 * Give agents an identity of their own: an agent that drives a person's own
 * browser session is, to the server, that person.
 */
interface ActorResolver
{
    public function resolve(): Actor;
}
