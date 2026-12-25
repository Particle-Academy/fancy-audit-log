<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** Some of a person's values may still be there. What could be cleared was cleared; run the erasure again once the cause is gone. */
final class ErasureIncomplete extends AuditException
{
    public function __construct(public readonly Erasure $erasure)
    {
        $why = implode(' ', array_map(static fn (string $chain, string $reason): string => "[{$chain}] {$reason}",
            array_map(strval(...), array_keys($erasure->failed)), $erasure->failed));
        parent::__construct("The erasure is NOT complete. {$erasure->values} values were cleared, and these chains may still hold the person: {$why}");
    }
}
