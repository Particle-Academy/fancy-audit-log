<?php

declare(strict_types=1);

namespace FancyAuditLog;

use Throwable;

/**
 * The database refused something other than saving an entry. Names what was
 * being done and the kind of failure. The database's own exception is left
 * behind on purpose: its message holds every value of the statement.
 */
final class StoreFailed extends AuditException
{
    /**
     * @template T
     *
     * @param  callable(): T  $work
     * @return T
     */
    public static function guard(string $doing, callable $work): mixed
    {
        try {
            return $work();
        } catch (AuditException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new self("The audit log failed while {$doing}: ".AuditWriteFailed::describe($e).'.');
        }
    }
}
