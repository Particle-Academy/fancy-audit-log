<?php

declare(strict_types=1);

namespace FancyCompliance\DataRights;

/** As in particle-academy/fancy-compliance after 0.1.2. Its data-rights part is not in a release yet. */
interface DataRegistrant
{
    public function key(): string;

    public function version(): string;

    public function export(SubjectKeys $keys, ExportWriter $writer): void;

    public function erase(SubjectKeys $keys, ErasurePlan $plan): void;

    public function holds(SubjectKeys $keys): int;
}
