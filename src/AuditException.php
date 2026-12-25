<?php

declare(strict_types=1);

namespace FancyAuditLog;

use RuntimeException;

/**
 * The base of everything this package throws. No message of any subclass holds
 * a payload value, and none carries the database exception as `previous`,
 * because Laravel's QueryException prints its bindings.
 */
class AuditException extends RuntimeException {}
