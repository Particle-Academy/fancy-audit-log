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
 * The events of particle-academy/fancy-passkeys. The credential id goes in as
 * `passkeyId`, which is on the personal list, so it leaves with the person.
 *
 * `PasskeyCertificateIssued` is left out on purpose: it carries a token.
 */
final readonly class PasskeyListener
{
    /** @var array<string, string> */
    public const EVENTS = [
        'FancyPasskeys\Laravel\Events\PasskeyRegistered' => 'registered',
        'FancyPasskeys\Laravel\Events\PasskeyAuthenticated' => 'used',
        'FancyPasskeys\Laravel\Events\PasskeyCloneDetected' => 'cloneDetected',
    ];

    public function __construct(private AuditLogManager $log, private PersonTypes $people, private FailureReporter $reporter) {}

    public function registered(object $event): void
    {
        $this->record('passkey.registered', $event->user, (string) $event->credential->id, Outcome::Succeeded);
    }

    /** Laravel's `Login` fires for the same sign-in. */
    public function used(object $event): void
    {
        $this->record('passkey.used', $event->user, (string) $event->credential->id, Outcome::Succeeded);
    }

    /** The event names a credential and a time, and no person. */
    public function cloneDetected(object $event): void
    {
        $this->record('passkey.clone_detected', null, (string) $event->credentialId, Outcome::Refused);
    }

    private function record(string $name, ?Authenticatable $user, string $credentialId, Outcome $outcome): void
    {
        try {
            $this->log->fact($name, $user === null ? Actor::unknown() : $this->people->actor($user), $this->people->subject($user), ['passkeyId' => $credentialId], $outcome);
        } catch (Throwable $e) {
            $this->reporter->trouble($e);
        }
    }
}
