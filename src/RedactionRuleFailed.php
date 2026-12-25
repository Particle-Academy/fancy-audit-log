<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** The app's redaction rule threw. The payload was replaced whole, and this names the class it threw, never its message. */
final class RedactionRuleFailed extends AuditException {}
