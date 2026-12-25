<?php

declare(strict_types=1);

namespace FancyAuditLog;

use FancyHashChain\CanonicalJson;

/**
 * One personal value, kept beside the chain. The chain holds only its digest,
 * so clearing the value and its salt leaves the chain valid.
 */
final readonly class PersonalValue
{
    public const ACTOR = 'actor';

    public const ON_BEHALF_OF = 'onBehalfOf';

    public const SUBJECT = 'subject';

    public const IP = 'ip';

    public const USER_AGENT = 'userAgent';

    /** Followed by the path inside the payload. */
    public const PAYLOAD = 'payload:';

    /** The same, for a value the app said whose it is. That person is kept with the value, and both are in its digest. */
    public const NAMED = 'named:';

    /** Reserved: the type an erased value is filed under. */
    public const ERASED = 'erased';

    /**
     * @param  string  $value  canonical JSON text
     * @param  string  $salt  32 bytes, as hex
     */
    public function __construct(
        public string $slot,
        public string $value,
        public string $salt,
        public ?string $personType,
        public ?string $personId,
    ) {}

    /** The slot is in the message, so an IP cannot be moved into the user agent's place. */
    public static function digest(string $slot, string $value, string $salt): string
    {
        return hash_hmac('sha256', $slot."\n".$value, strlen($salt) === 64 && ctype_xdigit($salt) ? (string) hex2bin($salt) : '');
    }

    public static function encode(mixed $value): string
    {
        return CanonicalJson::encode($value, strictIntegers: true);
    }

    /** The part of a slot an erasure entry names: the payload values nobody named an owner for all go with one person. */
    public static function group(string $slot): string
    {
        return str_starts_with($slot, self::PAYLOAD) ? 'payload' : $slot;
    }
}
