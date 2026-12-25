<?php

declare(strict_types=1);

namespace FancyAuditLog;

use Throwable;

/** An entry was not saved. Names the entry id, the event and the kind of failure, and nothing from the payload. */
final class AuditWriteFailed extends AuditException
{
    private function __construct(
        public readonly string $entryId,
        public readonly string $event,
        public readonly string $reason,
    ) {
        parent::__construct("Audit entry {$entryId} ({$event}) was not saved: {$reason}.");
    }

    public static function because(string $entryId, string $event, #[\SensitiveParameter] Throwable $cause): self
    {
        return new self($entryId, $event, $cause instanceof AuditRefused ? rtrim($cause->getMessage(), '.') : self::describe($cause));
    }

    /** The class and the SQL state. Never the message: a query exception's message holds the values. */
    public static function describe(#[\SensitiveParameter] Throwable $cause): string
    {
        $code = $cause->getCode();
        $state = is_string($code) && preg_match('/^[0-9A-Z]{1,8}\z/', $code) === 1 ? " [{$code}]" : '';

        return get_debug_type($cause).$state;
    }
}
