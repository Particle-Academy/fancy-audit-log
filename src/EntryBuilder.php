<?php

declare(strict_types=1);

namespace FancyAuditLog;

use Closure;
use DateTimeImmutable;
use stdClass;

/** Builds drafts. The only place where a body's fields are decided. */
final class EntryBuilder
{
    /** Event names under this belong to the package, so an app cannot fake a pruning entry. */
    public const RESERVED = 'audit_log.';

    private const EVENT_NAME = '/^[A-Za-z0-9][A-Za-z0-9_.:-]*\z/';

    /** @var Closure(string): string */
    private readonly Closure $salts;

    /**
     * @param  list<string>  $personTypes  subject types whose id names a person
     * @param  (Closure(string): string)|null  $salts  slot to 32 bytes of hex; random unless a test fixes it
     */
    public function __construct(
        private readonly Limits $limits,
        private readonly Redactor $redactor,
        private readonly array $personTypes = ['user'],
        ?Closure $salts = null,
    ) {
        $this->salts = $salts ?? static fn (string $slot): string => bin2hex(random_bytes(32));
    }

    public static function newId(): string
    {
        return bin2hex(random_bytes(16));
    }

    public static function isId(string $id): bool
    {
        return preg_match('/^[0-9a-f]{32}\z/', $id) === 1;
    }

    /**
     * @param  array<array-key, mixed>|stdClass  $payload
     * @param  string|null  $approval  the id of the approval entry this action relies on
     * @param  array<array-key, Subject>  $whose  the person a payload value belongs to, by its path
     */
    public function build(
        string $id,
        string $chain,
        Act $act,
        string $event,
        ?Subject $subject,
        #[\SensitiveParameter] array|stdClass $payload,
        Outcome $outcome,
        Actor $actor,
        Network $network,
        DateTimeImmutable $at,
        ?string $approval = null,
        ?string $corrects = null,
        #[\SensitiveParameter] array $whose = [],
    ): Draft {
        $this->assertEvent($event, $act);
        $actor = $this->actor($actor);
        $owners = array_map($this->owner(...), $whose);
        $clean = $this->redactor->payload($payload, array_map(strval(...), array_keys($owners)));
        $personal = [];
        $keep = function (string $slot, mixed $value, ?string $type, ?string $person) use (&$personal): string {
            $text = PersonalValue::encode($value);
            $salt = ($this->salts)($slot);
            $personal[] = new PersonalValue($slot, $text, $salt, $type, $person);

            return PersonalValue::digest($slot, $text, $salt);
        };

        $behind = $actor->behind();
        $actorField = $this->party($actor, PersonalValue::ACTOR, $keep);
        $behalfField = $actor->onBehalfOf === null ? null : $this->party($actor->onBehalfOf, PersonalValue::ON_BEHALF_OF, $keep);

        $subjectField = null;
        $subjectIsPerson = false;
        if ($subject !== null) {
            $this->assertType($subject->type, 'subject');
            $subjectId = $subject->id === null ? null : $this->id($subject->id, 'subject');
            $subjectIsPerson = $subjectId !== null && $this->isPerson($subject);
            $subjectField = [
                'digest' => $subjectIsPerson ? $keep(PersonalValue::SUBJECT, ['id' => $subjectId, 'type' => $subject->type], $subject->type, $subjectId) : null,
                'id' => $subjectIsPerson ? null : $subjectId,
                'type' => $subject->type,
            ];
        }

        // An address belongs to whoever acted. A value in the payload belongs to whom the app says; when it says nothing, to the
        // subject if that is a person. Otherwise it goes with whoever acted, so that it is erased at least with them.
        [$ownerType, $ownerId] = $subjectIsPerson ? [$subject->type, $subjectId] : [$behind?->type, $behind?->id];
        $digests = new stdClass;
        foreach ($clean->personal as $path => $value) {
            $owner = $owners[$path] ?? null;
            $digests->{$path} = $owner === null ? $keep(PersonalValue::PAYLOAD.$path, $value, $ownerType, $ownerId)
                : ['digest' => $keep(PersonalValue::NAMED.$path, ['person' => $owner, 'value' => $value], $owner['type'], $owner['id']), 'named' => true];
        }
        $userAgent = $network->userAgent === null ? null : $this->redactor->text($network->userAgent);

        return new Draft($id, $chain, [
            'act' => $act->value,
            'actor' => $actorField,
            // Checked when the entry is sealed. Text that is not an id is not worth keeping.
            'approval' => $approval === null ? null : (self::isId($approval) ? $approval : 'malformed'),
            'at' => Text::time($at),
            'chain' => $chain,
            'corrects' => $corrects,
            'event' => $event,
            'id' => $id,
            'network' => [
                'ip' => [
                    'digest' => $network->ip === null ? null : $keep(PersonalValue::IP, $network->ip, $behind?->type, $behind?->id),
                    'state' => $network->ipState,
                ],
                'userAgent' => [
                    'digest' => $userAgent === null ? null : $keep(PersonalValue::USER_AGENT, $userAgent, $behind?->type, $behind?->id),
                    'state' => $network->userAgentState,
                ],
            ],
            'onBehalfOf' => $behalfField,
            'outcome' => $outcome->value,
            'payload' => $clean->payload,
            'payloadPersonal' => $clean->personal === [] ? null : $digests,
            'purpose' => Entry::PURPOSE,
            'redacted' => $clean->redacted,
            'subject' => $subjectField,
            'v' => Entry::VERSION,
        ], $personal, $clean->ruleFailure);
    }

    private function isPerson(Subject $subject): bool
    {
        return $subject->isPerson || in_array($subject->type, $this->personTypes, true);
    }

    /** @return array{id: string, type: string} */
    private function owner(#[\SensitiveParameter] mixed $owner): array
    {
        if (! $owner instanceof Subject) {
            throw new AuditRefused('The owner of a payload value is a model or a Subject::of($type, $id), and not of type '.get_debug_type($owner).'.');
        }
        $this->assertType($owner->type, 'person');
        if ($owner->id === null || ! $this->isPerson($owner)) {
            throw new AuditRefused("A payload value can belong only to a person, and [{$owner->type}] is not a kind of person. List it in fancy-audit-log.person_types if it is.");
        }

        return ['id' => $this->id($owner->id, 'person'), 'type' => $owner->type];
    }

    /** The actor with its texts cleaned, or a refusal. A resolver's bad answer must not cost the entry, so callers check it first. */
    public function actor(Actor $actor): Actor
    {
        if ($actor->kind === Actor::ACCOUNT) {
            throw new AuditRefused('An account does not act. Use Actor::agent($id, Actor::account($account)).');
        }

        return $this->cleaned($actor);
    }

    private function cleaned(Actor $actor): Actor
    {
        if ($actor->isPerson()) {
            $this->assertType((string) $actor->type, 'person');
        }

        return $actor->with(
            $actor->kind === Actor::UNKNOWN ? null : $this->id((string) $actor->id, $actor->kind),
            $actor->name === null ? null : $this->line($actor->name),
            $actor->onBehalfOf === null ? null : $this->cleaned($actor->onBehalfOf),
            $actor->reason === null ? null : $this->line($actor->reason),
        );
    }

    /** A short text from the app: valid, at most as long as a name, and replaced when it has a secret's shape. */
    public function line(#[\SensitiveParameter] string $text): string
    {
        // Looked at before it is cut to size, so that the cut cannot leave the first half of a secret.
        return Redactor::looksSecret(Text::cut($text, $this->limits->name * 4)) ? Redactor::REDACTED : Text::cut($text, $this->limits->name);
    }

    /**
     * @param  Closure(string, mixed, ?string, ?string): string  $keep
     * @return array<string, string|null>
     */
    private function party(Actor $actor, string $slot, Closure $keep): array
    {
        $field = $actor->isPerson()
            ? ['digest' => $keep($slot, ['id' => $actor->id, 'name' => $actor->name, 'type' => $actor->type], $actor->type, $actor->id), 'id' => null, 'kind' => $actor->kind]
            : ['digest' => null, 'id' => $actor->id, 'kind' => $actor->kind];

        return $actor->reason === null ? $field : $field + ['reason' => $actor->reason];
    }

    /** The event name for a message, when it is one. Anything else could be a value put in the wrong place. */
    public static function nameable(string $event): string
    {
        return preg_match(self::EVENT_NAME, $event) === 1 && strlen($event) <= 191 && ! Redactor::looksSecret($event) ? $event : 'not an event name';
    }

    private function assertEvent(string $event, Act $act): void
    {
        if (preg_match(self::EVENT_NAME, $event) !== 1 || Redactor::looksSecret($event) || strlen($event) > $this->limits->event) {
            throw new AuditRefused("An event name is 1 to {$this->limits->event} letters, digits, dots, dashes, colons or underscores, such as invoice.voided.");
        }
        if ($act !== Act::Maintenance && str_starts_with(strtolower($event), self::RESERVED)) {
            throw new AuditRefused('Event names that start with '.self::RESERVED.' belong to the audit log itself.');
        }
    }

    private function assertType(string $type, string $what): void
    {
        if (preg_match('/^[A-Za-z0-9][A-Za-z0-9_.:\\\\-]*\z/', $type) !== 1 || strlen($type) > $this->limits->subjectType || $type === PersonalValue::ERASED) {
            throw new AuditRefused("A {$what} type is 1 to {$this->limits->subjectType} letters, digits, dots, dashes, colons, underscores or backslashes, and not \"".PersonalValue::ERASED.'".');
        }
    }

    private function id(string $id, string $what): string
    {
        if (strlen($id) > $this->limits->subjectId * 4 || mb_strlen($clean = Text::plain($id), 'UTF-8') > $this->limits->subjectId || $clean === '') {
            throw new AuditRefused("A {$what} id is 1 to {$this->limits->subjectId} characters.");
        }

        return $this->redactor->text($clean);
    }
}
