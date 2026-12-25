<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * The app's own rule, on top of the default ones. It sees each value after the
 * default redaction, so it can hide more and cannot bring anything back. If it
 * throws, the whole payload is replaced and the error is reported.
 */
interface RedactionRule
{
    /**
     * @param  string  $path  dotted, for example `card.holder.name`
     * @param  string  $key  the last key of the path
     * @param  mixed  $value  a string, integer, boolean, null, list or stdClass
     */
    public function shouldRedact(string $path, string $key, mixed $value): bool;
}
