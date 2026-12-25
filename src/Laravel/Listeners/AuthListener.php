<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Listeners;

use FancyAuditLog\Actor;
use FancyAuditLog\Laravel\AuditLogManager;
use FancyAuditLog\Laravel\FailureReporter;
use FancyAuditLog\Laravel\PersonTypes;
use FancyAuditLog\Outcome;
use Illuminate\Contracts\Auth\Authenticatable;
use Throwable;

/**
 * Laravel's sign-in events. The actor comes from the event and not from the
 * resolver: `Login` fires before the guard has set its user, and `Logout`
 * after the session was cleared.
 */
final readonly class AuthListener
{
    /** @var array<string, string> */
    public const EVENTS = [
        'Illuminate\Auth\Events\Login' => 'signedIn',
        'Illuminate\Auth\Events\Failed' => 'failed',
        'Illuminate\Auth\Events\Logout' => 'signedOut',
        'Illuminate\Auth\Events\Lockout' => 'lockedOut',
        'Illuminate\Auth\Events\PasswordReset' => 'passwordReset',
    ];

    public function __construct(private AuditLogManager $log, private PersonTypes $people, private FailureReporter $reporter) {}

    public function signedIn(object $event): void
    {
        $this->record('auth.signed_in', $event->user, $event->user, Outcome::Succeeded, ['guard' => (string) $event->guard]);
    }

    /**
     * Nobody signed in, so the actor is unknown. The account that was tried is
     * the subject. The event carries what was typed; none of it is recorded.
     */
    public function failed(object $event): void
    {
        $this->record('auth.sign_in_failed', null, $event->user, Outcome::Refused, ['guard' => (string) $event->guard]);
    }

    public function signedOut(object $event): void
    {
        $this->record('auth.signed_out', $event->user, $event->user, Outcome::Succeeded, ['guard' => (string) $event->guard]);
    }

    /** The event holds the request, with what was typed. None of it is recorded. */
    public function lockedOut(object $event): void
    {
        $this->record('auth.locked_out', null, null, Outcome::Refused, []);
    }

    public function passwordReset(object $event): void
    {
        $this->record('auth.password_reset', $event->user, $event->user, Outcome::Succeeded, []);
    }

    /** @param array<string, string> $payload */
    private function record(string $name, ?Authenticatable $actor, ?Authenticatable $subject, Outcome $outcome, array $payload): void
    {
        try {
            $this->log->fact($name, $actor === null ? Actor::unknown() : $this->people->actor($actor), $this->people->subject($subject), $payload, $outcome);
        } catch (Throwable $e) {
            // A full audit disk must not lock out the person who could fix it.
            $this->reporter->trouble($e);
        }
    }
}
