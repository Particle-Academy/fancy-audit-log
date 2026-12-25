<?php

declare(strict_types=1);

namespace FancyCompliance\DataRights;

final class DataRightsManager
{
    /** @var list<DataRegistrant> */
    private array $registrants = [];

    public function register(DataRegistrant $registrant): void
    {
        $this->registrants[] = $registrant;
    }

    /** @return list<DataRegistrant> */
    public function registrants(): array
    {
        return $this->registrants;
    }
}
