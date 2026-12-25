<?php

declare(strict_types=1);

namespace FancyAuditLog;

use DateTimeImmutable;
use FancyHashChain\CanonicalJson;
use stdClass;

/**
 * The stored form of an entry, contract `fancy-audit-log/1`. The exact
 * canonical text is kept in `body`, and that text is what is hashed.
 */
final class Entry
{
    public const VERSION = 1;

    /** Inside the hash, so that a chain of this log cannot pass for evidence of another kind. */
    public const PURPOSE = 'fancy-audit-log';

    /** Every key of a version 1 body, in order. */
    private const FIELDS = [
        'act', 'actor', 'approval', 'at', 'chain', 'corrects', 'event', 'id', 'network', 'onBehalfOf', 'outcome', 'payload',
        'payloadPersonal', 'purpose', 'redacted', 'sealedAt', 'seq', 'subject', 'v',
    ];

    public static function hash(string $previous, string $body): string
    {
        return hash('sha256', $previous."\n".$body);
    }

    /**
     * @param  array{id: string|null, status: string, reason: string|null}|null  $approval  the checked link
     * @return array<string, mixed> the row
     */
    public static function seal(Draft $draft, int $seq, string $previous, DateTimeImmutable $at, ?array $approval): array
    {
        $body = CanonicalJson::encode(['approval' => $approval, 'sealedAt' => Text::time($at), 'seq' => $seq] + $draft->fields, strictIntegers: true);

        return ['seq' => $seq] + self::columns(self::decode($body)) + [
            'body' => $body,
            'prev_hash' => $previous,
            'hash' => self::hash($previous, $body),
        ];
    }

    /** The body when it is one this version knows how to read, or null. Never a guess: an unknown one fails verification. */
    public static function known(string $text): ?stdClass
    {
        $body = json_decode($text);
        $has = static fn (mixed $part, string ...$keys): bool => $part instanceof stdClass
            && array_all($keys, static fn (string $key): bool => property_exists($part, $key));
        $fields = $body instanceof stdClass ? array_keys((array) $body) : [];
        sort($fields, SORT_STRING);
        $digest = static fn (mixed $part): bool => $part->digest === null || is_string($part->digest);

        return $fields === self::FIELDS && $body->v === self::VERSION && $body->purpose === self::PURPOSE
            && $has($body->actor, 'digest', 'id', 'kind')
            && ($body->onBehalfOf === null || $has($body->onBehalfOf, 'digest', 'id', 'kind'))
            && ($body->subject === null || $has($body->subject, 'digest', 'id', 'type'))
            && $has($body->network, 'ip', 'userAgent') && $has($body->network->ip, 'digest', 'state') && $has($body->network->userAgent, 'digest', 'state')
            && array_all(array_filter([$body->actor, $body->onBehalfOf, $body->subject, $body->network->ip, $body->network->userAgent]), $digest)
            && ($body->payloadPersonal === null || ($body->payloadPersonal instanceof stdClass
                && array_all((array) $body->payloadPersonal, static fn (mixed $part): bool => is_string($part) || (is_string($part->digest ?? null) && ($part->named ?? null) === true))))
            ? $body : null;
    }

    public static function decode(string $body): stdClass
    {
        $decoded = json_decode($body, false, 512, JSON_THROW_ON_ERROR);

        return $decoded instanceof stdClass ? $decoded : throw new AuditException('An audit body is an object.');
    }

    /**
     * The search columns, all repeated from the body. Reads show the body, and
     * verification compares every one of these with it.
     *
     * @return array<string, string|null>
     */
    public static function columns(stdClass $body): array
    {
        return [
            'chain' => $body->chain,
            'id' => $body->id,
            'act' => $body->act,
            'event' => $body->event,
            'outcome' => $body->outcome,
            'at' => $body->at,
            'sealed_at' => $body->sealedAt,
            'actor_kind' => $body->actor->kind,
            'actor_id' => $body->actor->id,
            'subject_type' => $body->subject?->type,
            'subject_id' => $body->subject?->id,
            'corrects' => $body->corrects,
        ];
    }

    /** @return array<string, string> every digest in a body, by slot */
    public static function digests(stdClass $body): array
    {
        $found = [
            PersonalValue::ACTOR => $body->actor->digest,
            PersonalValue::ON_BEHALF_OF => $body->onBehalfOf?->digest,
            PersonalValue::SUBJECT => $body->subject?->digest,
            PersonalValue::IP => $body->network->ip->digest,
            PersonalValue::USER_AGENT => $body->network->userAgent->digest,
        ];
        foreach ((array) $body->payloadPersonal as $path => $digest) {
            // Plain when nobody said whose the value is, and `{digest, named: true}` when somebody did.
            $found[is_string($digest) ? PersonalValue::PAYLOAD.$path : PersonalValue::NAMED.$path] = is_string($digest) ? $digest : $digest->digest;
        }

        return array_filter($found, static fn (?string $digest): bool => $digest !== null);
    }

    /** The slot that names the person a value belongs to, or null when it belongs to nobody. */
    public static function ownerSlot(stdClass $body, string $slot): ?string
    {
        if (in_array($slot, [PersonalValue::ACTOR, PersonalValue::ON_BEHALF_OF, PersonalValue::SUBJECT], true) || str_starts_with($slot, PersonalValue::NAMED)) {
            return $slot;
        }
        if (str_starts_with($slot, PersonalValue::PAYLOAD) && $body->subject?->digest !== null) {
            return PersonalValue::SUBJECT;
        }

        return match (true) {
            $body->actor->digest !== null => PersonalValue::ACTOR,
            $body->onBehalfOf?->digest !== null => PersonalValue::ON_BEHALF_OF,
            default => null,
        };
    }

    /**
     * Whether a value went to whoever acted only because nobody said whose it is. It goes when they are erased, and it is not
     * shown to them as theirs: it may well be somebody else's.
     */
    public static function isGuessed(stdClass $body, string $slot): bool
    {
        return str_starts_with($slot, PersonalValue::PAYLOAD) && $body->subject?->digest === null;
    }
}
