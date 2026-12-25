<?php

declare(strict_types=1);

namespace FancyAuditLog;

use DateTimeImmutable;

/** What may be said about a chain, from its last verification: never more than that run showed. */
final readonly class VerificationStatus
{
    public const NOT_VERIFIED = 'not_verified';

    public const VERIFIED = 'verified';

    public const STALE = 'stale';

    public const FAILED = 'failed';

    private function __construct(
        public string $state,
        public string $text,
        public ?int $seq = null,
        /** When a run last ended. */
        public ?string $at = null,
        /** When every remaining entry was last checked. */
        public ?string $fullAt = null,
        public ?string $problem = null,
        public ?int $problemSeq = null,
    ) {}

    public static function of(?ChainHead $head, HeadKeys $keys, DateTimeImmutable $now, int $staleDays): self
    {
        $last = $head?->verified;
        if ($head === null || $last === null || ! $keys->stateIsValid($head->chain, $last)) {
            return new self(self::NOT_VERIFIED, 'Not verified');
        }
        if ($last->problem !== null) {
            $where = $last->problemSeq === null ? '' : ' at entry '.number_format($last->problemSeq);

            return new self(self::FAILED, "Verification failed{$where} on ".self::day($last->at)." ({$last->problem}).", $last->seq, $last->at, $last->fullAt, $last->problem, $last->problemSeq);
        }
        $age = self::daysSince($last->at, $now);
        if ($age >= $staleDays) {
            return new self(self::STALE, "Last verified {$age} ".($age === 1 ? 'day' : 'days').' ago.', $last->seq, $last->at, $last->fullAt);
        }
        $text = 'Verified to entry '.number_format($last->seq).' on '.self::day($last->at).'.';
        $fullAge = $last->fullAt === null ? null : self::daysSince($last->fullAt, $now);
        if ($fullAge === null || $fullAge >= $staleDays) {
            $text .= $last->fullAt === null ? ' Older entries were not rechecked.' : ' Older entries were last rechecked on '.self::day($last->fullAt).'.';
        }

        return new self(self::VERIFIED, $text, $last->seq, $last->at, $last->fullAt);
    }

    /** @return array{state: string, text: string, seq: int|null, at: string|null, fullAt: string|null, problem: string|null, problemSeq: int|null} */
    public function toArray(): array
    {
        return get_object_vars($this);
    }

    private static function day(string $at): string
    {
        return new DateTimeImmutable($at)->format('j F Y');
    }

    private static function daysSince(string $at, DateTimeImmutable $now): int
    {
        return max(0, intdiv($now->getTimestamp() - new DateTimeImmutable($at)->getTimestamp(), 86_400));
    }
}
