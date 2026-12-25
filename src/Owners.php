<?php

declare(strict_types=1);

namespace FancyAuditLog;

use stdClass;

/** Which payload values have a named owner, so that a correction does not lose one. */
final class Owners
{
    /**
     * @param  object  $fields  of a body, or of a draft read back from the inbox
     * @return list<string>
     */
    public static function paths(object $fields): array
    {
        $personal = array_map(static fn (mixed $digest): object|string => is_array($digest) ? (object) $digest : $digest, (array) ($fields->payloadPersonal ?? []));

        return array_map(strval(...), array_keys(array_filter($personal, static fn (object|string $digest): bool => is_object($digest) && ($digest->named ?? false) === true)));
    }

    /**
     * The first of these paths that gets a new value without an owner, or null. A value above or below it counts: it takes
     * its place, or is a part of it. Null and a removed secret say nothing about anybody.
     *
     * @param  array<string, mixed>  $fields  of the draft, with its personal values already taken out
     * @param  list<string>  $owned
     */
    public static function lost(#[\SensitiveParameter] array $fields, array $owned): ?string
    {
        if ($owned === []) {
            return null;
        }
        $named = array_fill_keys(self::paths((object) $fields), true);
        foreach (self::leaves($fields['payload'], '') as $leaf) {
            $lost = isset($named[$leaf]) ? null : array_find($owned, static fn (string $path): bool => $path === $leaf || str_starts_with($path, $leaf.'.') || str_starts_with($leaf, $path.'.'));
            if ($lost !== null) {
                return $lost;
            }
        }

        return null;
    }

    /** @return iterable<string> */
    private static function leaves(#[\SensitiveParameter] mixed $value, string $path): iterable
    {
        if (is_array($value) || $value instanceof stdClass) {
            foreach ((array) $value as $key => $item) {
                yield from self::leaves($item, Redactor::path($path, (string) $key));
            }
        } elseif ($path !== '' && $value !== null && $value !== Redactor::REDACTED) {
            yield $path;
        }
    }
}
