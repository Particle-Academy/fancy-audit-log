<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\Limits;
use FancyAuditLog\Network;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Request;

/** The current request's address and user agent, as Laravel reports them. */
final readonly class RequestNetwork
{
    public function __construct(private Application $app, private Limits $limits, private bool $ip, private bool $userAgent) {}

    public function current(): Network
    {
        $request = $this->app->bound('request') ? $this->app->make('request') : null;
        // In a command or a worker Laravel binds a made-up request from 127.0.0.1. It never matched a route.
        if (! $request instanceof Request || ($this->app->runningInConsole() && $request->route() === null)) {
            return Network::of(null, null, $this->limits->userAgent, $this->ip, $this->userAgent);
        }

        return Network::of($request->ip(), $request->userAgent(), $this->limits->userAgent, $this->ip, $this->userAgent);
    }
}
