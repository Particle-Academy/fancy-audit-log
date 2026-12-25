<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * The IP address and user agent of the current request, each with a state:
 * `recorded`, `off` (the app switched it off) or `none` (there was nothing to
 * record). Those are different facts.
 */
final readonly class Network
{
    public const RECORDED = 'recorded';

    public const OFF = 'off';

    public const NONE = 'none';

    private function __construct(
        public string $ipState,
        public ?string $ip,
        public string $userAgentState,
        public ?string $userAgent,
    ) {}

    public static function of(?string $ip, ?string $userAgent, int $userAgentLimit = Limits::DEFAULTS['user_agent'], bool $recordIp = true, bool $recordUserAgent = true): self
    {
        $ip = $recordIp && $ip !== null && filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : null;
        $agent = $recordUserAgent && $userAgent !== null
            ? (string) preg_replace('/[\x00-\x1F\x7F]/', '', Text::cut($userAgent, $userAgentLimit))
            : '';

        return new self(
            $recordIp ? ($ip === null ? self::NONE : self::RECORDED) : self::OFF,
            $ip,
            $recordUserAgent ? ($agent === '' ? self::NONE : self::RECORDED) : self::OFF,
            $agent === '' ? null : $agent,
        );
    }

    /** No request: a queue worker, a command, or this package's own entries. */
    public static function none(): self
    {
        return self::of(null, null);
    }
}
