<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\AuditException;
use FancyAuditLog\AuditWriteFailed;
use FancyAuditLog\ChainDamaged;
use FancyAuditLog\Draft;
use FancyAuditLog\InvalidAuditConfiguration;
use FancyAuditLog\Limits;
use FancyAuditLog\Sealer;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Throwable;

/**
 * Saves a draft with its action or apart from it, and has it sealed once no
 * transaction of the app is open. Sealing never happens inside one: it would
 * hold the tenant's chain until that transaction ended.
 */
final class Writer
{
    public function __construct(
        private readonly DatabaseStore $store,
        private readonly Sealer $sealer,
        private readonly AfterTransaction $after,
        private readonly FailureReporter $reporter,
        private readonly DatabaseManager $databases,
        private readonly Repository $config,
        private readonly Limits $limits,
        private readonly bool $keepOnMain,
    ) {}

    /** Refuses a pair this database cannot honour, rather than quietly weakening it. */
    public function assertPossible(string $event, string $onRollback, string $onFailure): void
    {
        if ($onRollback === EventSettings::KEEP && $onFailure === EventSettings::FAIL && ! $this->keepOnMain && $this->isSqlite()) {
            throw new InvalidAuditConfiguration("The audit event [{$event}] is set to keep and fail. On SQLite a kept entry is written after the transaction ends, when it is too late to fail. Set on_failure to report for it.");
        }
    }

    public function write(Draft $draft, string $onRollback): void
    {
        $this->after->flushIdle();
        $db = $this->store->connection();
        $chain = $draft->chain;
        if ($db->transactionLevel() === 0) {
            $this->store->save($draft);
            $this->seal($chain);

            return;
        }
        if ($onRollback === EventSettings::KEEP) {
            // Whether the action will commit is not known yet, so the entry must not say it succeeded.
            $draft->onlyAttempted();
        }
        if ($onRollback !== EventSettings::KEEP || $this->keepOnMain) {
            $this->store->save($draft);
            $db->afterCommit(fn () => $this->seal($chain));

            return;
        }
        if ($this->isSqlite()) {
            $this->after->run($db, fn () => $this->saveLate($draft));

            return;
        }
        new DatabaseStore(fn (): Connection => $this->second($db), $this->limits)->save($draft);
        $this->after->run($db, fn () => $this->seal($chain));
    }

    /** The entry is saved already, so a failure here costs nothing but time: the next write or verification seals it. */
    private function seal(string $chain): void
    {
        try {
            $this->sealer->seal($chain);
        } catch (ChainDamaged $e) {
            $this->reporter->trouble($e);
        } catch (Throwable $e) {
            $this->reporter->trouble(new AuditException("Audit chain [{$chain}] could not be sealed now: ".AuditWriteFailed::describe($e).'. Its entries are saved and wait.'));
        }
    }

    private function saveLate(Draft $draft): void
    {
        try {
            $this->store->save($draft);
        } catch (Throwable $e) {
            $this->reporter->notSaved(AuditWriteFailed::because($draft->id, $draft->event(), $e));

            return;
        }
        $this->seal($draft->chain);
    }

    private function isSqlite(): bool
    {
        return $this->store->connection()->getDriverName() === 'sqlite';
    }

    /** A second connection to the same database. Named after its settings, so an app that switches databases per tenant is followed. */
    private function second(Connection $db): Connection
    {
        $settings = $db->getConfig();
        unset($settings['name']);
        $name = 'audit_log_keep_'.substr(hash('sha256', serialize($settings)), 0, 12);
        if ($this->config->get("database.connections.{$name}") === null) {
            $this->config->set("database.connections.{$name}", $settings);
        }

        return $this->databases->connection($name);
    }
}
