<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * The end of a chain does not carry a valid keyed check value, so nothing may
 * be added to it: a new entry would write a valid value over the evidence.
 * Entries stay in the inbox until it is looked into.
 */
final class ChainDamaged extends AuditException
{
    public static function head(string $chain): self
    {
        return new self("The end of audit chain [{$chain}] fails its keyed check. Nothing was added to it. Run audit-log:verify; if the application key was changed, list the old one in app.previous_keys.");
    }
}
