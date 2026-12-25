<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** @internal ends the walk of a payload over a limit; the entry is still written, with a marker */
final class TooLarge extends AuditException {}
