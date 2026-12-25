<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\Limits;
use FancyAuditLog\Network;
use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Exception\ConflictingHeadersException;

/** The current request's address and user agent, as Laravel reports them. */
final readonly class RequestNetwork
{
    public function __construct(private Limits $limits, private bool $ip, private bool $userAgent) {}

    public function current(): Network
    {
        $app = Container::getInstance();
        $request = $app->bound('request') ? $app->make('request') : null;
        // In a command or a worker Laravel binds a made-up request from 127.0.0.1. It never matched a route.
        if (! $request instanceof Request || ($app->runningInConsole() && $request->route() === null)) {
            return Network::of(null, null, $this->limits->userAgent, $this->ip, $this->userAgent);
        }

        return Network::of(self::address($request), $request->userAgent(), $this->limits->userAgent, $this->ip, $this->userAgent);
    }

    /** None when the proxy's headers contradict each other: which of them is true is not known, and it may not cost the entry. */
    private static function address(Request $request): ?string
    {
        try {
            $ip = $request->ip();
        } catch (ConflictingHeadersException) {
            return null;
        }

        // What Symfony answers from the second time on, after it has thrown once.
        return $ip === '0.0.0.0' ? null : $ip;
    }
}
