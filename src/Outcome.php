<?php

declare(strict_types=1);

namespace FancyAuditLog;

enum Outcome: string
{
    case Succeeded = 'succeeded';
    case Refused = 'refused';
    case Failed = 'failed';
    /** It was tried, and the log does not know how it ended. */
    case Attempted = 'attempted';

    public static function of(self|string $outcome): self
    {
        return $outcome instanceof self ? $outcome : (self::tryFrom($outcome)
            ?? throw new AuditRefused('An outcome is one of: succeeded, refused, failed, attempted.'));
    }
}
