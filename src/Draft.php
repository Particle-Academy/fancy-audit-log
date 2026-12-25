<?php

declare(strict_types=1);

namespace FancyAuditLog;

/**
 * An entry that is ready to be saved but has no number yet. Everything in it
 * is already redacted, and personal values are already apart from the rest.
 */
final class Draft
{
    /**
     * @param  array<string, mixed>  $fields  the body without `seq`, `sealedAt` and the checked `approval`
     * @param  list<PersonalValue>  $personal
     */
    public function __construct(
        public readonly string $id,
        public readonly string $chain,
        public array $fields,
        public readonly array $personal,
        public readonly ?string $ruleFailure = null,
    ) {}

    /** The one change allowed after building: it cannot be known yet whether the action will hold. */
    public function onlyAttempted(): void
    {
        if ($this->fields['outcome'] === Outcome::Succeeded->value) {
            $this->fields['outcome'] = Outcome::Attempted->value;
        }
    }

    public function event(): string
    {
        return (string) $this->fields['event'];
    }

    /**
     * Its stored form, still without the keyed check that {@see HeadKeys::signed()} adds.
     *
     * @return array{id: string, chain: string, saved_at: string, fields: string, personal: string}
     */
    public function toRow(): array
    {
        return [
            'id' => $this->id,
            'chain' => $this->chain,
            'saved_at' => (string) $this->fields['at'],
            'fields' => PersonalValue::encode($this->fields),
            'personal' => PersonalValue::encode(array_map(static fn (PersonalValue $p): array => get_object_vars($p), $this->personal)),
        ];
    }

    /**
     * Only for a row whose keyed check was good.
     *
     * @param  array<string, mixed>  $row
     */
    public static function fromRow(#[\SensitiveParameter] array $row): self
    {
        $personal = json_decode((string) $row['personal'], true, 512, JSON_THROW_ON_ERROR);

        return new self(
            (string) $row['id'],
            (string) $row['chain'],
            (array) json_decode((string) $row['fields'], false, 512, JSON_THROW_ON_ERROR),
            array_map(static fn (array $p): PersonalValue => new PersonalValue(...$p), $personal),
        );
    }
}
