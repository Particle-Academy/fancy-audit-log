<?php

declare(strict_types=1);

namespace FancyAuditLog\Tests\Support;

use Illuminate\Contracts\Debug\ExceptionHandler;
use Throwable;

/** The app's exception handler, as a list. */
final class Reported implements ExceptionHandler
{
    /** @var list<Throwable> */
    public array $all = [];

    public ?Throwable $throws = null;

    public function report(Throwable $e): void
    {
        $this->all[] = $e;
        if ($this->throws !== null) {
            throw $this->throws;
        }
    }

    public function shouldReport(Throwable $e): bool
    {
        return true;
    }

    public function render($request, Throwable $e)
    {
        throw $e;
    }

    public function renderForConsole($output, Throwable $e): void
    {
        throw $e;
    }
}
