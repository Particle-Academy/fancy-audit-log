<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * The keyed check on the end of each chain. The chain formula holds no secret,
 * so somebody who can write to the database could recompute every hash; they
 * cannot make this value without the application key.
 */
final readonly class HeadKeys
{
    /** @var non-empty-list<string> the current key first, then the previous ones */
    private array $keys;

    /** @param list<string> $previous */
    public function __construct(#[\SensitiveParameter] string $current, #[\SensitiveParameter] array $previous = [])
    {
        $keys = array_map(self::raw(...), [$current, ...array_values(array_filter($previous, static fn ($key): bool => is_string($key) && $key !== ''))]);
        if (strlen($keys[0]) < 16) {
            throw new InvalidAuditConfiguration('The audit log needs the application key (app.key) to protect the end of each chain.');
        }
        $this->keys = $keys;
    }

    public function head(ChainHead $head): string
    {
        return $this->mac(0, 'head', "{$head->chain}\n{$head->seq}\n{$head->hash}");
    }

    public function headIsValid(ChainHead $head): bool
    {
        return $this->matches('head', "{$head->chain}\n{$head->seq}\n{$head->hash}", $head->mac);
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
    public function pseudonym(string $type, string $id): string
    {
        return $this->mac(0, 'pseudonym', $type."\x1F".$id);
    }

    private static function stateText(string $chain, VerifiedState $s): string
    {
        return implode("\n", [$chain, $s->seq, $s->hash, $s->at, $s->fullAt ?? '-', $s->problem ?? '-', $s->problemSeq ?? '-']);
    }

    private function matches(string $use, string $text, string $mac): bool
    {
        foreach (array_keys($this->keys) as $i) {
            if (hash_equals($this->mac($i, $use, $text), $mac)) {
                return true;
            }
        }

        return false;
    }

    private function mac(int $key, string $use, string $text): string
    {
        return hash_hmac('sha256', $text, hash_hmac('sha256', 'fancy-audit-log.'.$use, $this->keys[$key], true));
    }

    private static function raw(#[\SensitiveParameter] string $key): string
    {
        return str_starts_with($key, 'base64:') ? (string) base64_decode(substr($key, 7), true) : $key;
    }
}
