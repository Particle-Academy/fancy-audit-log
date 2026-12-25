<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Listeners;

use FancyAuditLog\Outcome;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Laravel's sign-in events. The actor comes from the event and not from the
 * resolver: `Login` fires before the guard has set its user, and `Logout`
 * after the session was cleared.
 */
final readonly class AuthListener
{
    use RecordsFacts;

    /** @var array<string, string> */
    public const EVENTS = [
        'Illuminate\Auth\Events\Login' => 'signedIn',
        'Illuminate\Auth\Events\Failed' => 'failed',
        'Illuminate\Auth\Events\Logout' => 'signedOut',
        'Illuminate\Auth\Events\Lockout' => 'lockedOut',
        'Illuminate\Auth\Events\PasswordReset' => 'passwordReset',
    ];

    public function signedIn(object $event): void
    {
        $this->withGuard('auth.signed_in', $event->user, $event, Outcome::Succeeded);
    }

    /**
     * Nobody signed in, so the actor is unknown. The account that was tried is
     * the subject. The event carries what was typed; none of it is recorded.
     */
    public function failed(object $event): void
    {
        $this->withGuard('auth.sign_in_failed', null, $event, Outcome::Refused);
    }

    public function signedOut(object $event): void
    {
        $this->withGuard('auth.signed_out', $event->user, $event, Outcome::Succeeded);
    }

    /** The event holds the request, with what was typed. None of it is recorded. */
    public function lockedOut(object $event): void
    {
        $this->record('auth.locked_out', null, null, [], Outcome::Refused);
    }

    public function passwordReset(object $event): void
    {
        $this->record('auth.password_reset', $event->user, $event->user, [], Outcome::Succeeded);
    }

    private function withGuard(string $name, ?Authenticatable $actor, object $event, Outcome $outcome): void
    {
        $this->record($name, $actor, $event->user, ['guard' => (string) $event->guard], $outcome, (string) $event->guard);
    }
}
