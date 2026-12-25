<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\AuditException;
use FancyAuditLog\AuditWriteFailed;
use FancyAuditLog\Laravel\Events\EntryNotSaved;
use Illuminate\Container\Container;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Throwable;

/** Tells the app that something went wrong while its action goes on. Never throws, and never says anything about a payload. */
final class FailureReporter
{
    private bool $busy = false;

    public function __construct(private readonly ?string $channel) {}

    public function notSaved(AuditWriteFailed $e): void
    {
        $this->tell($e, ['entry' => $e->entryId, 'event' => $e->event],
            fn () => Container::getInstance()->make('events')->dispatch(new EntryNotSaved($e->entryId, $e->event, $e->reason)));
    }

    /** Trouble that did not cost an entry: a resolver that threw, a chain that could not be sealed. */
    public function trouble(#[\SensitiveParameter] Throwable $e): void
    {
        $this->tell($e, []);
    }

    /** @param array<string, string> $context */
    private function tell(#[\SensitiveParameter] Throwable $e, array $context, ?callable $also = null): void
    {
        if ($this->busy) {
            // A listener that audits the failure to audit would come back here for ever.
            self::lastResort($e);

            return;
        }
        $this->busy = true;
        $ways = [
            fn () => Container::getInstance()->make(ExceptionHandler::class)->report($e),
            $this->channel === null ? null : fn () => Container::getInstance()->make('log')->channel($this->channel)->error($e->getMessage(), $context),
            $also,
        ];
        try {
            foreach (array_filter($ways) as $way) {
                try {
                    $way();
                } catch (Throwable) {
                    self::lastResort($e);
                }
            }
        } finally {
            $this->busy = false;
        }
    }

    private static function lastResort(#[\SensitiveParameter] Throwable $e): void
    {
        // Only this package's messages are known to hold no values.
        error_log('fancy-audit-log: '.str_replace(["\r", "\n"], ' ', $e instanceof AuditException ? $e->getMessage() : AuditWriteFailed::describe($e)));
    }
}
