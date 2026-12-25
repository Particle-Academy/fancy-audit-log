<?php

declare(strict_types=1);

namespace FancyAuditLog;

/** The caller asked for something the log does not do: a reserved event name, an object in a payload, an approval by an agent. */
final class AuditRefused extends AuditException {}
