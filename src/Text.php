<?php

declare(strict_types=1);

namespace FancyAuditLog;

use DateTimeImmutable;
use DateTimeZone;

/** The few text rules every part of an entry shares. */
final class Text
{
    /** Valid UTF-8, with U+FFFD where it was not. Hidden characters are kept: a viewer must show them. */
    public static function clean(string $text): string
    {
        if (mb_check_encoding($text, 'UTF-8')) {
            return $text;
        }
        $before = mb_substitute_character();
        mb_substitute_character(0xFFFD);
        try {
            return mb_scrub($text, 'UTF-8');
        } finally {
            mb_substitute_character($before);
        }
    }

    /** As {@see self::clean()}, and without NUL, which PostgreSQL text and PHP object keys cannot hold. */
    public static function plain(string $text): string
    {
        return str_replace("\0", "\u{FFFD}", self::clean($text));
    }

    public static function cut(string $text, int $characters): string
    {
        // Cut the bytes first, so an enormous string is never copied whole.
        return mb_substr(self::plain(substr($text, 0, $characters * 4)), 0, $characters, 'UTF-8');
    }

    /** Untrusted text for a terminal or a log line: one line, cut, and with every hidden character shown as its number. */
    public static function shown(string $text, int $characters = 200): string
    {
        return (string) preg_replace_callback('/[\p{C}\p{Zl}\p{Zp}]/u', static fn (array $m): string => sprintf('[U+%04X]', mb_ord($m[0], 'UTF-8')), self::cut($text, $characters));
    }

    /** The one time format: UTC, six decimals. Fixed width, so text order is time order. */
    public static function time(DateTimeImmutable $at): string
    {
        return $at->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.u\Z');
    }

    /** A decimal as ECMAScript's Number::toString prints it, so a Node port writes the same bytes. */
    public static function decimal(float $number): string
    {
        if (! is_finite($number)) {
            return is_nan($number) ? 'NaN' : ($number > 0 ? 'Infinity' : '-Infinity');
        }
        if ($number === 0.0) {
            return '0';
        }
        // 17 significant digits always survive the trip; the first shorter text that does is the shortest.
        for ($precision = 0; $precision < 17; $precision++) {
            $text = sprintf('%.'.$precision.'e', abs($number));
            if ((float) $text === abs($number)) {
                break;
            }
        }
        [$mantissa, $exponent] = explode('e', $text);
        $digits = rtrim(str_replace('.', '', $mantissa), '0');
        $count = strlen($digits);
        $point = (int) $exponent + 1;
        $out = match (true) {
            $count <= $point && $point <= 21 => $digits.str_repeat('0', $point - $count),
            0 < $point && $point <= 21 => substr($digits, 0, $point).'.'.substr($digits, $point),
            -6 < $point && $point <= 0 => '0.'.str_repeat('0', -$point).$digits,
            default => $digits[0].($count > 1 ? '.'.substr($digits, 1) : '').'e'.($point > 0 ? '+' : '-').abs($point - 1),
        };

        return ($number < 0 ? '-' : '').$out;
    }
}
