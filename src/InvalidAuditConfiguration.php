<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** A setting the package cannot honour. Thrown at boot where it can be, never read as "no limit". */
final class InvalidAuditConfiguration extends AuditException {}
