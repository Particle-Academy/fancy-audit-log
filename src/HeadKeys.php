<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * The keyed checks. The chain formula holds no secret, so somebody who can
 * write to the database could recompute every hash; they cannot make any of
 * these values without the application key. Each use has a key of its own,
 * derived from the application key and the name of the use, so that a value made
 * for one can never pass for another.
 */
final readonly class HeadKeys
{
    private const SHORTEST = 16;

    /** @var non-empty-list<string> the current key first, then the previous ones */
    private array $keys;

    /** @param array<array-key, mixed> $previous */
    public function __construct(#[\SensitiveParameter] string $current, #[\SensitiveParameter] array $previous = [])
    {
        $keys = [self::raw($current, 'app.key')];
        foreach ($previous as $key) {
            // An empty item is how an unset environment variable looks. Anything else must be a key.
            if ($key !== null && $key !== '') {
                $keys[] = self::raw($key, 'app.previous_keys');
            }
        }
        $this->keys = $keys;
    }

    /** The end of a chain, and how far it was pruned. */
    public function head(ChainHead $head): string
    {
        return $this->mac(0, 'head', self::headText($head));
    }

    public function headIsValid(ChainHead $head): bool
    {
        return $this->matches('head', self::headText($head), $head->mac);
    }

    /**
     * An inbox row with its check. It covers everything the sealer uses.
     *
     * @param  array<string, string>  $row
     * @return array<string, string>
     */
    public function signed(#[\SensitiveParameter] array $row): array
    {
        return $row + ['mac' => $this->mac(0, 'inbox', self::inboxText($row))];
    }

    /** @param array<string, mixed> $row */
    public function inboxIsValid(#[\SensitiveParameter] array $row): bool
    {
        return $this->matches('inbox', self::inboxText($row), (string) $row['mac']);
    }

    /**
     * The exact text of an inbox row. Lengths first, so that no two rows have the same text.
     *
     * @param  array<string, mixed>  $row
     */
    public static function inboxText(#[\SensitiveParameter] array $row): string
    {
        return self::joined(array_map(static fn (string $column): string => (string) $row[$column], ['id', 'chain', 'saved_at', 'fields', 'personal']));
    }

    /** One sealed entry, so that a link to it can be checked without walking the chain. */
    public function entry(string $chain, int $seq, string $hash): string
    {
        return $this->mac(0, 'entry', "{$chain}\n{$seq}\n{$hash}");
    }

    public function entryIsValid(string $chain, int $seq, string $hash, string $mac): bool
    {
        return $this->matches('entry', "{$chain}\n{$seq}\n{$hash}", $mac);
    }

    public function state(string $chain, VerifiedState $state): string
    {
        return $this->mac(0, 'verified', self::stateText($chain, $state));
    }

    public function stateIsValid(string $chain, VerifiedState $state): bool
    {
        return $this->matches('verified', self::stateText($chain, $state), $state->mac);
    }

    /** The name an erased person's values are filed under when the app gives none. */
    public function pseudonym(string $type, #[\SensitiveParameter] string $id): string
    {
        return $this->mac(0, 'pseudonym', $type."\x1F".$id);
    }

    /** @return non-empty-list<string> how the list of erased people names somebody, under the current key and then each previous one */
    public function erased(string $type, #[\SensitiveParameter] string $id): array
    {
        return array_map(fn (int $i): string => $this->mac($i, 'erased', $type."\x1F".$id), array_keys($this->keys));
    }

    /** @param array<string, mixed> $row */
    public function erasedRow(array $row): string
    {
        return $this->mac(0, 'erased-row', self::erasedText($row));
    }

    /** @param array<string, mixed> $row */
    public function erasedRowIsValid(array $row): bool
    {
        return $this->matches('erased-row', self::erasedText($row), (string) $row['mac']);
    }

    /** @param array<string, mixed> $row */
    private static function erasedText(array $row): string
    {
        return self::joined([(string) $row['who'], (string) $row['erased_at'], $row['pseudonym'] === null ? '-' : '+'.$row['pseudonym']]);
    }

    private static function headText(ChainHead $head): string
    {
        return "{$head->chain}\n{$head->seq}\n{$head->hash}\n{$head->prunedSeq}";
    }

    private static function stateText(string $chain, VerifiedState $s): string
    {
        return implode("\n", [$chain, $s->seq, $s->hash, $s->at, $s->fullAt ?? '-', $s->problem ?? '-', $s->problemSeq ?? '-']);
    }

    /** @param list<string> $parts */
    private static function joined(#[\SensitiveParameter] array $parts): string
    {
        return implode('', array_map(static fn (string $part): string => strlen($part).':'.$part, $parts));
    }

    private function matches(string $use, #[\SensitiveParameter] string $text, string $mac): bool
    {
        foreach (array_keys($this->keys) as $i) {
            if (hash_equals($this->mac($i, $use, $text), $mac)) {
                return true;
            }
        }

        return false;
    }

    private function mac(int $key, string $use, #[\SensitiveParameter] string $text): string
    {
        return hash_hmac('sha256', $text, hash_hmac('sha256', 'fancy-audit-log.'.$use, $this->keys[$key], true));
    }

    private static function raw(#[\SensitiveParameter] mixed $key, string $setting): string
    {
        $raw = is_string($key) && str_starts_with($key, 'base64:') ? base64_decode(substr($key, 7), true) : $key;
        if (! is_string($raw) || strlen($raw) < self::SHORTEST) {
            // A key that decodes to nothing would make every check one that anybody can compute.
            throw new InvalidAuditConfiguration("The audit log protects its chains with the application key, and [{$setting}] holds one that is missing, not valid base64 or shorter than ".self::SHORTEST.' bytes.');
        }

        return $raw;
    }
}
