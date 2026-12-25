<?php

declare(strict_types=1);

namespace FancyPasskeys;

/** The part of the real class that the listener reads, with one field it must leave alone. */
final readonly class StoredCredential
{
    public function __construct(public string $id, public string $publicKey) {}
}
