<?php

declare(strict_types=1);

namespace FancyCompliance\DataRights;

/** Keeps what it is given. The real one writes to an export. */
final class ExportWriter
{
    /** @var array<string, mixed> */
    public array $sections = [];

    public function json(string $section, mixed $data, ?int $rows = null): self
    {
        $this->sections[$section] = $data;

        return $this;
    }
}
