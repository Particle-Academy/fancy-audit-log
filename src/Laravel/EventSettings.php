<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\InvalidAuditConfiguration;

/** `on_failure` and `on_rollback`, per event name. Checked whole when built. */
final readonly class EventSettings
{
    public const FAIL = 'fail';

    public const REPORT = 'report';

    public const WITH_ACTION = 'with_action';

    public const KEEP = 'keep';

    /** @var array{default: string, events: array<string, string>} */
    private array $failure;

    /** @var array{default: string, events: array<string, string>} */
    private array $rollback;

    /**
     * @param  array<string, mixed>  $onFailure
     * @param  array<string, mixed>  $onRollback
     */
    public function __construct(array $onFailure, array $onRollback)
    {
        $this->failure = self::checked('on_failure', $onFailure, [self::FAIL, self::REPORT]);
        $this->rollback = self::checked('on_rollback', $onRollback, [self::WITH_ACTION, self::KEEP]);
    }

    public function onFailure(string $event): string
    {
        return self::pick($this->failure, $event);
    }

    public function onRollback(string $event): string
    {
        return self::pick($this->rollback, $event);
    }

    /** @param array{default: string, events: array<string, string>} $setting */
    private static function pick(array $setting, string $event): string
    {
        if (isset($setting['events'][$event])) {
            return $setting['events'][$event];
        }
        $best = null;
        foreach (array_keys($setting['events']) as $pattern) {
            $pattern = (string) $pattern;
            $regex = '/^'.str_replace('\*', '.*', preg_quote($pattern, '/')).'\z/';
            if (preg_match($regex, $event) === 1 && ($best === null || strlen($pattern) > strlen($best))) {
                $best = $pattern;
            }
        }

        return $best === null ? $setting['default'] : $setting['events'][$best];
    }

    /**
     * @param  array<string, mixed>  $setting
     * @param  array{string, string}  $allowed  the first is the default
     * @return array{default: string, events: array<string, string>}
     */
    private static function checked(string $name, array $setting, array $allowed): array
    {
        $checked = ['default' => $setting['default'] ?? $allowed[0], 'events' => (array) ($setting['events'] ?? [])];
        foreach ([$checked['default'], ...array_values($checked['events'])] as $value) {
            if (! in_array($value, $allowed, true)) {
                throw new InvalidAuditConfiguration("The audit log setting [{$name}] is one of: ".implode(', ', $allowed).'.');
            }
        }

        return $checked;
    }
}
