<?php

declare(strict_types=1);

use FancyAuditLog\Limits;
use FancyAuditLog\RedactedPayload;
use FancyAuditLog\RedactionRule;
use FancyAuditLog\Redactor;

/** Names shared by the tests. Loaded once by Pest.php, and by the writer script on its own. */
function auditRedact(array|stdClass $payload, array $limits = [], ?RedactionRule $rule = null): RedactedPayload
{
    return new Redactor(Limits::of($limits), rule: $rule)->payload($payload);
}
