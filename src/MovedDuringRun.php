<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** The chain was pruned or had values erased while it was being verified, more often than the run may begin again. */
final class MovedDuringRun extends AuditException {}
