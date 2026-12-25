<?php

declare(strict_types=1);

namespace FancyAuditLog;

use Generator;

/** Reads rows page by page, by a number that must rise. A database can hold anything there, and SQLite even text, so it is checked. */
final class Pages
{
    /**
     * @param  callable(int|null): list<array<string, mixed>>  $page  the rows after this number, or from the very first one
     * @param  bool  $quiet  just stop when the number does not rise, for a caller whose rows are checked elsewhere
     * @return Generator<int, array<string, mixed>>
     */
    public static function each(callable $page, string $by, bool $quiet = false): Generator
    {
        for ($after = null; $rows = $page($after);) {
            foreach ($rows as $row) {
                yield $row;
            }
            $next = (int) $rows[array_key_last($rows)][$by];
            if ($quiet && $after !== null && $next <= $after) {
                return;
            }
            $after = self::next($after, $next);
        }
    }

    public static function next(?int $after, int $next): int
    {
        return $after === null || $next > $after ? $next
            : throw new AuditException("The audit tables hold a row whose number is not one, after {$after}. It was changed in the database. Run audit-log:verify.");
    }
}
