<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel\Compliance;

use Composer\InstalledVersions;
use FancyAuditLog\Eraser;
use FancyAuditLog\Limits;
use FancyAuditLog\Laravel\PersonTypes;
use FancyAuditLog\Pages;
use FancyAuditLog\Presenter;
use FancyAuditLog\Store;
use FancyAuditLog\StoreFailed;
use FancyCompliance\DataRights\DataRegistrant;
use FancyCompliance\DataRights\ErasurePlan;
use FancyCompliance\DataRights\ExportWriter;
use FancyCompliance\DataRights\SubjectKeys;
use Illuminate\Container\Container;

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

    public function key(): string
    {
        return self::KEY;
    }

    public function version(): string
    {
        return InstalledVersions::isInstalled(self::PACKAGE) ? (InstalledVersions::getPrettyVersion(self::PACKAGE) ?? 'unknown') : 'unknown';
    }

    /**
     * Every entry the person appears in, with their own values filled in and nobody else's. A payload value that is filed under
     * them only because nobody said whose it is stays out, and `leftOut` says so.
     */
    public function export(SubjectKeys $keys, ExportWriter $writer): void
    {
        $store = Container::getInstance()->make(Store::class);
        $limits = Container::getInstance()->make(Limits::class);
        $present = new Presenter($store, $limits->corrections);
        $sections = 0;
        foreach ($this->people($keys) as [$type, $id]) {
            foreach (StoreFailed::guard('exporting', fn (): array => $store->chainsOf($type, $id)) as $chain) {
                // One section per page, so that a long history is never in memory at once.
                for ($after = null; $seqs = StoreFailed::guard('exporting', fn (): array => $store->seqsOf($chain, $type, $id, $after, $limits->pageMax)); $after = Pages::next($after, end($seqs))) {
                    $entries = StoreFailed::guard('exporting', fn (): array => $present->present($store->entriesAt($chain, $seqs), [$type, $id]));
                    $writer->json(sprintf('entries-%04d', ++$sections), $entries);
                }
            }
        }
        if ($sections === 0) {
            $writer->json('entries-0001', []);
        }
    }

    public function erase(SubjectKeys $keys, ErasurePlan $plan): void
    {
        foreach ($this->people($keys) as [$type, $id]) {
            $done = Container::getInstance()->make(Eraser::class)->erase($type, $id, $plan->pseudonym());
            $plan->anonymise('audit_log_personal', $done->values);
            $plan->retain('audit_log_entries', $done->entries, self::RETAIN_REASON);
        }
    }

    public function holds(SubjectKeys $keys): int
    {
        $store = Container::getInstance()->make(Store::class);

        return StoreFailed::guard('counting', fn (): int => array_sum(array_map(static fn (array $person): int => $store->countOf(...$person), $this->people($keys))));
    }

    /** @return list<array{string, string}> the person under each type this log files them by */
    private function people(SubjectKeys $keys): array
    {
        $people = [];
        foreach ((array) Container::getInstance()->make('config')->get('fancy-audit-log.compliance.keys', []) as $type => $key) {
            $id = $keys->get((string) $key);
            if ((is_string($id) && $id !== '') || is_int($id)) {
                $people[] = [Container::getInstance()->make(PersonTypes::class)->canonical((string) $type), (string) $id];
            }
        }

        return $people;
    }
}
