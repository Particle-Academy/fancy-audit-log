<?php

declare(strict_types=1);

namespace FancyAuditLog;

use FancyHashChain\CanonicalJson;
use stdClass;
use Throwable;

/**
 * Turns a payload into what may be stored: normalised, then redacted, then
 * measured, in one bounded walk, and only then are personal values taken out.
 *
 * It works by key name and by a few known value shapes. It misses a secret
 * written inside ordinary text.
 */
final class Redactor
{
    public const REDACTED = '[redacted]';

    public const PERSONAL = '[personal]';

    /** A key is secret when, in lower case and with separators removed, it contains one of these. */
    public const SECRET_WORDS = [
        'password', 'passwd', 'passphrase', 'secret', 'token', 'apikey', 'authorization', 'cookie', 'credential',
        'privatekey', 'signingkey', 'sessionid', 'otp', 'recoverycode', 'cvv', 'cvc', 'cardnumber',
        'pwd', 'passcode', 'accesskey', 'encryptionkey', 'securitycode',
    ];

    /** A key is personal when it is one of these, or ends with one that starts with `*`, in the singular or the plural. */
    public const PERSONAL_KEYS = [
        'name', 'ip', 'dob', '*customername', '*contactname', '*clientname', '*recipientname', '*ownername', '*billingname', '*shippingname',
        '*legalname', '*givenname', '*familyname', '*maidenname', '*nickname', '*clientip', '*customerip', '*remoteip', '*sourceip', '*userip', '*loginip', '*firstname', '*middlename', '*lastname', '*fullname', '*displayname', '*surname', '*username',
        '*email', '*phone', '*phonenumber', '*telephone', '*mobile', '*address', '*postcode', '*postalcode', '*zipcode',
        '*dateofbirth', '*birthdate', '*birthday', '*nationalid', '*useragent', '*passkeyid',
    ];

    private const SECRET_MARKS = ['whsec_', 'sk_live_', 'sk_test_', 'rk_live_', 'ghp_', 'github_pat_', 'xoxb-', 'xoxp-'];

    private const SECRET_PATTERNS = [
        '/-----BEGIN [A-Z0-9 ]*PRIVATE KEY/',
        '/\bBearer\s+[A-Za-z0-9._~+\/=-]/i',
        '/ey[JA][A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/',
    ];

    private const MAX_SAFE_INTEGER = 9007199254740991;

    /** @var array<string, true> */
    private array $notSecret = [];

    /** @var list<string> */
    private array $personalKeys;

    private int $members = 0;

    /** @var array<string, true> */
    private array $redacted = [];

    /**
     * @param  list<string>  $notSecret  keys that only look secret, such as `token_count`
     * @param  list<string>  $personalKeys  more personal keys, in the form of {@see self::PERSONAL_KEYS}
     */
    public function __construct(
        private readonly Limits $limits,
        array $notSecret = [],
        array $personalKeys = [],
        private readonly ?RedactionRule $rule = null,
    ) {
        foreach ($notSecret as $key) {
            $this->notSecret[self::squash($key)] = true;
        }
        $this->personalKeys = [...self::PERSONAL_KEYS, ...array_map(
            static fn (string $key): string => (str_starts_with($key, '*') ? '*' : '').self::squash($key), $personalKeys)];
    }

    /**
     * @param  array<array-key, mixed>|stdClass  $payload
     * @param  list<string>  $named  paths whose values are personal whatever their key, because the app says whose they are
     */
    public function payload(#[\SensitiveParameter] array|stdClass $payload, array $named = []): RedactedPayload
    {
        $this->members = 0;
        $this->redacted = [];
        try {
            $clean = $this->members($payload, false, '', 1);
            $bytes = strlen(CanonicalJson::encode($clean, strictIntegers: true));
            if ($bytes > $this->limits->payloadBytes) {
                throw new TooLarge("payload of {$bytes} bytes, limit {$this->limits->payloadBytes} bytes");
            }
        } catch (TooLarge $e) {
            return new RedactedPayload("[too large: {$e->getMessage()}]");
        } catch (RedactionRuleFailed $e) {
            return new RedactedPayload(self::REDACTED, ruleFailure: $e->getMessage());
        }
        $personal = [];
        $left = array_fill_keys($named, true);
        $clean = $this->takePersonal($clean, '', $personal, $named, $left);
        $paths = array_map(strval(...), array_keys($this->redacted));
        foreach (array_map(strval(...), array_keys($left)) as $path) {
            // Under a redacted key there is nothing left to belong to anybody.
            if (! array_any($paths, static fn (string $gone): bool => $path === $gone || str_starts_with($path, $gone.'.'))) {
                throw new AuditRefused('The payload has no value of its own at ['.self::shown($path).'], so nobody can be named as its owner. A value under a personal key, such as `address`, is kept whole: name the owner of that. '
                    ."A dot joins keys; a dot that is part of a key has a backslash before it: 'guest\\.note' is the key `guest.note`.");
            }
        }
        sort($paths, SORT_STRING);
        ksort($personal, SORT_STRING);

        return new RedactedPayload($clean, $paths, $personal);
    }

    /** One line of text outside a payload, such as an id or a user agent: replaced whole if it has a secret's shape. */
    public function text(#[\SensitiveParameter] string $text): string
    {
        return self::looksSecret($text) ? self::REDACTED : $text;
    }

    public static function looksSecret(#[\SensitiveParameter] string $text): bool
    {
        foreach (self::SECRET_MARKS as $mark) {
            if (str_contains($text, $mark)) {
                return true;
            }
        }
        foreach (self::SECRET_PATTERNS as $pattern) {
            // false is a pattern that gave up. Not knowing counts as secret.
            if (preg_match($pattern, $text) !== 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  array<array-key, mixed>|stdClass  $container
     * @return list<mixed>|stdClass
     */
    private function members(array|stdClass $container, bool $list, string $path, int $depth): array|stdClass
    {
        if ($depth > $this->limits->payloadDepth) {
            throw new TooLarge("more than {$this->limits->payloadDepth} levels");
        }
        // A cast, not get_object_vars(): that one drops a key that starts with NUL.
        $members = (array) $container;
        if ($this->members + count($members) > $this->limits->payloadKeys) {
            throw new TooLarge("more than {$this->limits->payloadKeys} keys");
        }
        $this->members += count($members);
        $out = [];
        foreach ($members as $rawKey => $value) {
            $key = $list ? (string) $rawKey : $this->key((string) $rawKey, $out);
            $here = self::path($path, $key);
            if (! $list && ($this->isSecretKey((string) $rawKey) || self::looksSecret((string) $rawKey))) {
                $out[$key] = $this->hide($here);

                continue;
            }
            $clean = $this->value($value, $here, $depth);
            if ($clean !== self::REDACTED && $this->ruleHides($here, $key, $clean)) {
                $clean = $this->hide($here);
            }
            $out[$key] = $clean;
        }

        return $list ? array_values($out) : (object) $out;
    }

    private function value(mixed $value, string $path, int $depth): mixed
    {
        if ($value === null || is_bool($value)) {
            return $value;
        }
        if (is_int($value)) {
            return abs($value) > self::MAX_SAFE_INTEGER ? (string) $value : $value;
        }
        if (is_float($value)) {
            return Text::decimal($value);
        }
        if (is_string($value)) {
            return self::looksSecret($value) ? $this->hide($path) : $this->fitting($value);
        }
        if (is_array($value) || $value instanceof stdClass) {
            return $this->members($value, is_array($value) && array_is_list($value), $path, $depth + 1);
        }
        throw new AuditRefused('The payload holds a '.get_debug_type($value)." at [{$path}]. A payload holds arrays, strings, numbers, booleans and null; turn an object into those first.");
    }

    /** @param array<array-key, mixed> $taken */
    private function key(#[\SensitiveParameter] string $raw, array $taken): string
    {
        $key = $base = self::looksSecret($raw) ? self::REDACTED : str_replace("\0", "\u{FFFD}", $this->fitting($raw));
        for ($n = 2; array_key_exists($key, $taken); $n++) {
            $key = "{$base}~{$n}";
        }

        return $key;
    }

    private function fitting(#[\SensitiveParameter] string $text): string
    {
        $limit = $this->limits->payloadString;
        // Four bytes a character at most, so a huge string is refused before it is copied.
        if (strlen($text) > $limit * 4 || mb_strlen($clean = Text::clean($text), 'UTF-8') > $limit) {
            throw new TooLarge('string of '.strlen($text)." bytes, limit {$limit} characters");
        }

        return $clean;
    }

    private function hide(string $path): string
    {
        $this->redacted[$path] = true;

        return self::REDACTED;
    }

    private function isSecretKey(#[\SensitiveParameter] string $key): bool
    {
        // A key longer than a string may be is refused by fitting() before this is asked.
        $squashed = self::squash($key);
        if (isset($this->notSecret[$squashed])) {
            return false;
        }
        foreach (self::SECRET_WORDS as $word) {
            if (str_contains($squashed, $word)) {
                return true;
            }
        }

        return false;
    }

    private function isPersonalKey(string $key): bool
    {
        $squashed = self::squash($key);
        // `emails` and `addresses` hold what `email` and `address` hold.
        $forms = [$squashed, ...(str_ends_with($squashed, 's') ? [substr($squashed, 0, -1)] : []), ...(str_ends_with($squashed, 'es') ? [substr($squashed, 0, -2)] : [])];
        foreach ($this->personalKeys as $known) {
            foreach ($forms as $form) {
                if ($known[0] === '*' ? str_ends_with($form, substr($known, 1)) : $form === $known) {
                    return true;
                }
            }
        }

        return false;
    }

    private function ruleHides(string $path, string $key, mixed $value): bool
    {
        if ($this->rule === null) {
            return false;
        }
        try {
            return $this->rule->shouldRedact($path, $key, $value);
        } catch (Throwable $e) {
            // Its message may quote the value it was given, so only its class goes on.
            throw new RedactionRuleFailed(get_debug_type($e));
        }
    }

    /**
     * @param  array<array-key, mixed>|stdClass  $container
     * @param  array<string, mixed>  $personal  filled with the values, by path
     * @param  list<string>  $named
     * @param  array<string, true>  $left  the named paths not seen yet
     * @return list<mixed>|stdClass
     */
    private function takePersonal(array|stdClass $container, string $path, array &$personal, array $named, array &$left): array|stdClass
    {
        $list = is_array($container);
        $out = [];
        foreach ((array) $container as $key => $value) {
            $key = (string) $key;
            $here = self::path($path, $key);
            unset($left[$here]);
            if ($value !== null && $value !== self::REDACTED && ((! $list && $this->isPersonalKey($key)) || in_array($here, $named, true))) {
                $personal[$here] = $value;
                $value = self::PERSONAL;
            } elseif (is_array($value) || $value instanceof stdClass) {
                $value = $this->takePersonal($value, $here, $personal, $named, $left);
            }
            $out[$key] = $value;
        }

        return $list ? array_values($out) : (object) $out;
    }

    /** A path as a message may show it. */
    public static function shown(#[\SensitiveParameter] string $path): string
    {
        return self::looksSecret($path) ? self::REDACTED : Text::shown($path);
    }

    /** Keys joined with dots; a dot or a backslash inside a key gets a backslash before it. */
    public static function path(string $path, string $key): string
    {
        return ($path === '' ? '' : $path.'.').addcslashes($key, '.\\');
    }

    private static function squash(string $key): string
    {
        return strtolower((string) preg_replace('/[^A-Za-z0-9]+/', '', $key));
    }
}
