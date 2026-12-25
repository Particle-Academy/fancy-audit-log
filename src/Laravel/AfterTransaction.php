<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use Closure;
use Illuminate\Database\Connection;
use Illuminate\Database\Events\TransactionCommitted;
use Illuminate\Database\Events\TransactionRolledBack;

/**
 * Work that waits for the outermost transaction to end, however it ends.
 * Laravel's own afterCommit() drops its callbacks on a rollback, and a kept
 * entry must outlive exactly that.
 */
final class AfterTransaction
{
    /** @var array<string, list<array{Connection, Closure(): void}>> by connection name */
    private array $waiting = [];

    /** @param Closure(): void $work must not throw */
    public function run(Connection $connection, Closure $work): void
    {
        $this->waiting[(string) $connection->getName()][] = [$connection, $work];
    }

    public function ended(TransactionCommitted|TransactionRolledBack $event): void
    {
        // An inner rollback is not the end: the outer transaction still holds its locks.
        if ($event->connection->transactionLevel() === 0) {
            $this->flush((string) $event->connection->getName());
        }
    }

    /** What is left when no event came, for example after a failed commit. Called before the next write and when the app ends. */
    public function flushIdle(): void
    {
        foreach (array_keys($this->waiting) as $name) {
            if ($this->waiting[$name] !== [] && $this->waiting[$name][0][0]->transactionLevel() === 0) {
                $this->flush((string) $name);
            }
        }
    }

    private function flush(string $name): void
    {
        $work = $this->waiting[$name] ?? [];
        unset($this->waiting[$name]);
        foreach ($work as [, $run]) {
            $run();
        }
    }
}
