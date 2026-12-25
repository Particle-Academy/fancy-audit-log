<?php

declare(strict_types=1);

namespace FancyPasskeys\Laravel\Events;

use FancyPasskeys\StoredCredential;
use Illuminate\Contracts\Auth\Authenticatable;

/** The shape of the event in particle-academy/fancy-passkeys, which would bring third-party packages with it. */
final class PasskeyAuthenticated
{
    public function __construct(public readonly Authenticatable $user, public readonly StoredCredential $credential) {}
}
