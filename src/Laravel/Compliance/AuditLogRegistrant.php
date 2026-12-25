<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Compliance;

use Composer\InstalledVersions;
use FancyAuditLog\Eraser;
use FancyAuditLog\Limits;
use FancyAuditLog\Presenter;
use FancyAuditLog\Store;
use FancyCompliance\DataRights\DataRegistrant;
use FancyCompliance\DataRights\ErasurePlan;
use FancyCompliance\DataRights\ExportWriter;
use FancyCompliance\DataRights\SubjectKeys;
use Illuminate\Contracts\Container\Container;

/**
 * The audit log's part of a person's data rights, for apps that have
 * particle-academy/fancy-compliance. Nothing happens in the grace period:
 * that package calls erase() only when a request runs.
 */
final readonly class AuditLogRegistrant implements DataRegistrant
{
    public const KEY = 'fancy-audit-log.entries';

    public const RETAIN_REASON = 'Security record: the entries stay in a hash chain, with the personal values that were beside it cleared.';

    private const PACKAGE = 'particle-academy/fancy-audit-log';

    public function __construct(private Container $app) {}

    public function key(): string
    {
        return self::KEY;
    }

    public function version(): string
    {
        return InstalledVersions::isInstalled(self::PACKAGE) ? (InstalledVersions::getPrettyVersion(self::PACKAGE) ?? 'unknown') : 'unknown';
    }

    /** Every entry the person appears in, with their own values filled in and nobody else's. */
    public function export(SubjectKeys $keys, ExportWriter $writer): void
    {
        $store = $this->app->make(Store::class);
        $present = new Presenter($store);
        $size = $this->app->make(Limits::class)->pageMax;
        $entries = [];
        foreach ($this->people($keys) as [$type, $id]) {
            foreach ($store->chainsOf($type, $id) as $chain) {
                $seqs = array_values(array_unique(array_column($store->valuesOf($chain, $type, $id), 'seq')));
                foreach (array_chunk($seqs, $size) as $part) {
                    array_push($entries, ...$present->present($store->entriesAt($chain, $part), [$type, $id]));
                }
            }
        }
        $writer->json('entries', $entries);
    }

    public function erase(SubjectKeys $keys, ErasurePlan $plan): void
    {
        foreach ($this->people($keys) as [$type, $id]) {
            $done = $this->app->make(Eraser::class)->erase($type, $id, $plan->pseudonym());
            $plan->anonymise('audit_log_personal', $done->values);
            $plan->retain('audit_log_entries', $done->entries, self::RETAIN_REASON);
        }
    }

    public function holds(SubjectKeys $keys): int
    {
        $store = $this->app->make(Store::class);
        $values = 0;
        foreach ($this->people($keys) as [$type, $id]) {
            foreach ($store->chainsOf($type, $id) as $chain) {
                $values += count($store->valuesOf($chain, $type, $id));
            }
        }

        return $values;
    }

    /** @return list<array{string, string}> the person under each type this log files them by */
    private function people(SubjectKeys $keys): array
    {
        $people = [];
        foreach ((array) $this->app->make('config')->get('fancy-audit-log.compliance.keys', []) as $type => $key) {
            $id = $keys->get((string) $key);
            if ((is_string($id) && $id !== '') || is_int($id)) {
                $people[] = [(string) $type, (string) $id];
            }
        }

        return $people;
    }
}
