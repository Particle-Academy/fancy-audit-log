<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Console;

use FancyAuditLog\AuditRefused;
use FancyAuditLog\InboxDesk;
use Illuminate\Console\Command;

/** Records that somebody looked at a refused inbox row. It never seals one that fails its check. */
final class ResolveCommand extends Command
{
    protected $signature = 'audit-log:resolve
        {row : The number audit-log:verify gives for the inbox row}
        {--delete : Delete the row as well. Take a copy first: only its fingerprint is kept}';

    protected $description = 'Record a decision about an inbox row that was refused, so that audit-log:verify can pass again';

    public function handle(InboxDesk $desk): int
    {
        $row = (string) $this->argument('row');
        // Somebody who writes to the table chooses the number, so it can be zero or less.
        if ((string) (int) $row !== $row) {
            $this->error('Give the number of an inbox row, as audit-log:verify prints it.');

            return self::FAILURE;
        }
        try {
            $print = $desk->resolve((int) $row, (bool) $this->option('delete'));
        } catch (AuditRefused $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }
        $this->line($print === null
            ? "Inbox row {$row} is good after all. It was put back and sealed."
            : "Recorded on the platform chain. Inbox row {$row} ".($this->option('delete') ? 'was deleted' : 'stays where it is').", sha256 {$print}.");

        return self::SUCCESS;
    }
}
