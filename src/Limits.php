<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * Every limit, checked once. A zero, a negative number or an unknown name is
 * refused, never read as "no limit".
 */
final readonly class Limits
{
    /** @var array<string, int> */
    public const DEFAULTS = [
        'payload_bytes' => 8192,
        'payload_depth' => 8,
        'payload_keys' => 100,
        'payload_string' => 2048,
        'event' => 96,
        'subject_type' => 191,
        'subject_id' => 191,
        'name' => 191,
        'user_agent' => 512,
        'page' => 50,
        'page_max' => 200,
        'seal_batch' => 500,
        'seal_retries' => 5,
        'seal_retry_wait_ms' => 20,
        'prune_batch' => 10_000,
        'erase_batch' => 500,
        'verify_page' => 500,
        'verify_restarts' => 3,
        'stale_days' => 7,
        'waiting_minutes' => 60,
        'corrections' => 20,
    ];

    /** The width of the column behind the limit. A larger value could not be stored. */
    private const CEILINGS = ['event' => 191, 'subject_type' => 191, 'subject_id' => 191];

    private function __construct(
        public int $payloadBytes,
        public int $payloadDepth,
        public int $payloadKeys,
        public int $payloadString,
        public int $event,
        public int $subjectType,
        public int $subjectId,
        public int $name,
        public int $userAgent,
        public int $page,
        public int $pageMax,
        public int $sealBatch,
        public int $sealRetries,
        public int $sealRetryWaitMs,
        public int $pruneBatch,
        public int $eraseBatch,
        public int $verifyPage,
        public int $verifyRestarts,
        public int $staleDays,
        public int $waitingMinutes,
        public int $corrections,
    ) {}

    /** @param array<string, mixed> $given merged over the defaults */
    public static function of(array $given = []): self
    {
        $values = self::DEFAULTS;
        foreach ($given as $name => $value) {
            if (! array_key_exists($name, self::DEFAULTS)) {
                throw new InvalidAuditConfiguration("There is no audit log limit called [{$name}].");
            }
            $values[$name] = self::positive("limits.{$name}", $value);
            $ceiling = self::CEILINGS[$name] ?? PHP_INT_MAX;
            if ($values[$name] > $ceiling) {
                throw new InvalidAuditConfiguration("The audit log limit [{$name}] can be at most {$ceiling}, the width of its column.");
            }
        }
        if ($values['page'] > $values['page_max']) {
            throw new InvalidAuditConfiguration('The audit log limit [page] is larger than [page_max].');
        }

        return new self(...array_values($values));
    }

    /** A whole number of at least 1. Accepts digits as text, because that is what an environment variable is. */
    public static function positive(string $name, mixed $value): int
    {
        $number = is_string($value) && preg_match('/^[0-9]{1,18}\z/', $value) === 1 ? (int) $value : $value;
        if (! is_int($number) || $number < 1) {
            throw new InvalidAuditConfiguration("The audit log setting [{$name}] must be a whole number of at least 1.");
        }

        return $number;
    }
}
