<?php

declare(strict_types=1);

namespace FancyAuditLog;

enum Act: string
{
    case Action = 'action';
    case Approval = 'approval';
    case Correction = 'correction';
    /** Written by this package only: opening a chain, pruning, erasing. */
    case Maintenance = 'maintenance';
}
