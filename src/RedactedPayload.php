<?php

declare(strict_types=1);

namespace FancyAuditLog;

use stdClass;

/** @internal what {@see Redactor::payload()} made of a payload */
final readonly class RedactedPayload
{
    /**
     * @param  stdClass|string  $payload  an object, or one of the two texts that replace a whole payload. An
     *                                    app's payload is always an object, so it cannot pass for either
     * @param  list<string>  $redacted  paths, never values
     * @param  array<string, mixed>  $personal  values by path
     * @param  string|null  $ruleFailure  the class the app's rule threw
     */
    public function __construct(
        public stdClass|string $payload,
        public array $redacted = [],
        public array $personal = [],
        public ?string $ruleFailure = null,
    ) {}
}
