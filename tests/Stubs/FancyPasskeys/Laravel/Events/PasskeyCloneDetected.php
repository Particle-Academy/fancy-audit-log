<?php

declare(strict_types=1);

namespace FancyPasskeys\Laravel\Events;

/** The shape of the event in particle-academy/fancy-passkeys. */
final class PasskeyCloneDetected
{
    public function __construct(public readonly string $credentialId, public readonly string $detectedAt) {}
}
