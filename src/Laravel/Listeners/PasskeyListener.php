<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Listeners;

use FancyAuditLog\Outcome;

/**
 * The events of particle-academy/fancy-passkeys. The credential id goes in as
 * `passkeyId`, which is on the personal list, so it leaves with the person.
 *
 * `PasskeyCertificateIssued` is left out on purpose: it carries a token.
 */
final readonly class PasskeyListener
{
    use RecordsFacts;

    /** @var array<string, string> */
    public const EVENTS = [
        'FancyPasskeys\Laravel\Events\PasskeyRegistered' => 'registered',
        'FancyPasskeys\Laravel\Events\PasskeyAuthenticated' => 'used',
        'FancyPasskeys\Laravel\Events\PasskeyCloneDetected' => 'cloneDetected',
    ];

    public function registered(object $event): void
    {
        $this->record('passkey.registered', $event->user, $event->user, ['passkeyId' => (string) $event->credential->id], Outcome::Succeeded);
    }

    /** Laravel's `Login` fires for the same sign-in. */
    public function used(object $event): void
    {
        $this->record('passkey.used', $event->user, $event->user, ['passkeyId' => (string) $event->credential->id], Outcome::Succeeded);
    }

    /** The event names a credential and a time, and no person. */
    public function cloneDetected(object $event): void
    {
        $this->record('passkey.clone_detected', null, null, ['passkeyId' => (string) $event->credentialId], Outcome::Refused);
    }
}
