<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * An operator's way out of a refused inbox row. Nothing is ever sealed by
 * hand: the decision is recorded on the platform chain, which is never pruned,
 * with a fingerprint of the row, and the row itself stays unless asked otherwise.
 */
final readonly class InboxDesk
{
    public const REFUSED = 'audit_log.waiting_refused';

    public function __construct(private Store $store, private Sealer $sealer) {}

    /** The command to type for a row. A number below zero would be read as an option, so it comes after the options. */
    public static function command(int $position, bool $delete = false): string
    {
        return 'audit-log:resolve '.($position < 0 ? ($delete ? '--delete ' : '')."-- {$position}" : $position.($delete ? ' --delete' : ''));
    }

    /** The fingerprint of a row that was dealt with, or null when it was good after all and was put back. */
    public function resolve(int $position, bool $delete): ?string
    {
        return StoreFailed::guard('resolving an inbox row', function () use ($position, $delete): ?string {
            $row = $this->store->inboxRow($position);
            if ($row === null || $row['refused'] === null) {
                throw new AuditRefused("There is no refused inbox row {$position}. Run audit-log:verify to see which there are.");
            }
            $problem = $this->sealer->problemWith($row);
            if ($problem === null) {
                // Sealed only if its check is good, whatever became of it since.
                $this->store->refuse($position, null);
                $this->sealer->sealAll((string) $row['chain']);

                return null;
            }

            return $this->sealer->hold(Chains::PLATFORM, function (ChainHead $platform) use ($position, $row, $delete): string {
                // Again, now that no other decision can be recorded: somebody else may have put it back or dealt with it.
                $now = $this->store->inboxRow($position);
                $problem = $now === null || $now['refused'] === null || self::fingerprint($now) !== self::fingerprint($row) ? null : $this->sealer->problemWith($now);
                if ($problem === null) {
                    throw new AuditRefused("Inbox row {$position} was just dealt with by somebody else, so nothing was recorded. Run audit-log:verify to see what is left.");
                }
                $print = self::fingerprint($now);
                if (! $delete && self::isResolved($this->store, $now)) {
                    return $print;
                }
                $id = $this->sealer->append($platform, self::REFUSED, [
                    'chain' => Text::shown((string) $row['chain']), 'deleted' => $delete, 'problem' => $problem, 'row' => $position, 'sha256' => $print,
                ]);
                $delete ? $this->store->claim($position) : $this->store->resolve($position, $id);

                return $print;
            });
        });
    }

    /** Whether a refused row was dealt with. The mark on the row proves nothing: the entry it names must be about these exact bytes. */
    public static function isResolved(Store $store, #[\SensitiveParameter] array $row): bool
    {
        $entry = is_string($row['resolved_by']) ? $store->find(Chains::PLATFORM, $row['resolved_by']) : null;
        $body = $entry === null ? null : Entry::known((string) $entry['body']);

        return $body !== null && $body->act === Act::Maintenance->value && $body->event === self::REFUSED
            && ($body->payload->row ?? null) === (int) $row['position'] && ($body->payload->sha256 ?? null) === self::fingerprint($row);
    }

    /** @param array<string, mixed> $row */
    public static function fingerprint(#[\SensitiveParameter] array $row): string
    {
        return hash('sha256', HeadKeys::inboxText($row).$row['mac']);
    }
}
