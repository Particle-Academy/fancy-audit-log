<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\Actor;
use FancyAuditLog\AuditException;
use FancyAuditLog\AuditRefused;
use FancyAuditLog\InvalidAuditConfiguration;
use FancyAuditLog\Store;
use FancyAuditLog\Subject;
use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\Relation;

/**
 * One word per kind of person, so that the same user is the same person as an
 * actor, a subject, a filter, a reader and in an erasure. Every one of those
 * asks this one map. User 1 and admin 1 are two people.
 *
 * The map is made once, when the app boots. Laravel's `auth:admin` middleware
 * changes `auth.defaults.guard` while it runs, so that setting says nothing
 * later about who `user` is.
 */
final class PersonTypes
{
    public const USER = 'user';

    public const UNKNOWN = 'person_type_unknown';

    /** @var array<string, string> type by exact class */
    private array $classes = [];

    /** @var array<string, string|null> type by guard, for providers without a model; null when the guard has no provider */
    private array $guards = [];

    /** @var list<string> the types of providers without a model */
    private array $modelless = [];

    /** @var list<string> */
    private array $words;

    /** Several providers, and nothing that says which one `user` is. */
    private bool $unclear;

    /**
     * @param  array<string, mixed>  $auth  Laravel's `auth` settings
     * @param  array<array-key, mixed>  $declared  the package's `person_types`: words, or a class and its word
     */
    public function __construct(array $auth, array $declared, ?string $userProvider)
    {
        $providers = array_filter((array) ($auth['providers'] ?? []), is_array(...));
        if ($userProvider !== null && ! isset($providers[$userProvider])) {
            throw new InvalidAuditConfiguration("The audit log setting [user_provider] names [{$userProvider}], which is not in auth.providers.");
        }
        $guards = (array) ($auth['guards'] ?? []);
        $default = $userProvider ?? $guards[$auth['defaults']['guard'] ?? '']['provider'] ?? (count($providers) === 1 ? (string) array_key_first($providers) : null);
        $this->unclear = $default === null && count($providers) > 1;

        $types = [];
        foreach (array_keys($providers) as $name) {
            // A provider that is called `user` and is not the default one must not become the same word.
            $types[$name] = $name === $default ? self::USER : ($name === self::USER ? 'provider:user' : (string) $name);
        }
        // The default provider first, so that a model two providers share is `user`.
        uksort($types, static fn ($a, $b): int => ((string) $b === $default) <=> ((string) $a === $default));
        foreach ($types as $name => $type) {
            $class = $providers[$name]['model'] ?? null;
            if (is_string($class) && $class !== '') {
                $this->classes[ltrim($class, '\\')] ??= $type;
            } else {
                $this->modelless[] = $type;
            }
        }
        foreach ($guards as $guard => $settings) {
            $provider = $settings['provider'] ?? null;
            if ($provider === null || in_array($types[$provider] ?? null, $this->modelless, true)) {
                $this->guards[$guard] = $provider === null ? null : $types[$provider];
            }
        }
        $words = [self::USER];
        foreach ($declared as $class => $type) {
            $words[] = (string) $type;
            if (is_string($class)) {
                $this->classes[ltrim($class, '\\')] = (string) $type;
            }
        }
        $this->words = array_values(array_unique([...$words, ...array_values($types)]));
    }

    /** @return list<string> */
    public function all(): array
    {
        return $this->words;
    }

    /** @param string|null $guard the guard that let them in, when that is known */
    public function actor(Authenticatable $user, ?string $guard = null): Actor
    {
        $type = $this->typeOf($user, $guard);
        if ($type === null) {
            return Actor::unknown(self::UNKNOWN);
        }
        // isset() and not a read: a strict model throws for an attribute it does not have.
        $name = isset($user->name) && is_string($user->name) ? $user->name : null;

        return Actor::person($type, (string) $user->getAuthIdentifier(), $name);
    }

    public function subject(#[\SensitiveParameter] Subject|Model|Authenticatable|null $subject, ?string $guard = null): ?Subject
    {
        if ($subject instanceof Subject) {
            $type = $this->canonical($subject->type);
            $class = Relation::getMorphedModel($subject->type) ?? $subject->type;

            return match (true) {
                $subject->id === null => $subject,
                is_subclass_of($class, Authenticatable::class) => Subject::person($type, $subject->id),
                default => Subject::of($type, $subject->id),
            };
        }
        if ($subject instanceof Authenticatable) {
            $type = $this->typeOf($subject, $guard);

            return $type === null ? null : Subject::person($type, (string) $subject->getAuthIdentifier());
        }

        return $subject === null ? null : Subject::of($subject->getMorphClass(), (string) $subject->getKey());
    }

    /** The word for a kind of person that may be given as its class or its morph name. Anything else comes back as it is. */
    public function canonical(string $type): string
    {
        if (in_array($type, $this->words, true)) {
            return $type;
        }
        $known = $this->classes[ltrim($type, '\\')] ?? $this->classes[Relation::getMorphedModel($type) ?? ''] ?? null;
        if ($known !== null) {
            $this->assertClear();
        }

        return $known ?? $type;
    }

    /** For an erasure: the word, or a refusal when nobody was ever filed under it. A slip there would look like success. */
    public function known(string $type, Store $store): string
    {
        $word = $this->canonical($type);
        if (! in_array($word, $this->words, true) && ! $store->hasPersonType($word)) {
            throw new AuditRefused("The audit log knows no kind of person called [{$type}]. It knows: ".implode(', ', $this->words).'. Add one of your own to fancy-audit-log.person_types.');
        }

        return $word;
    }

    /**
     * The exact class decides. A subclass may be another table with ids of its
     * own, so it is not taken for its parent: it goes by its own name until
     * the app says otherwise in `person_types`.
     */
    private function typeOf(Authenticatable $user, ?string $guard): ?string
    {
        $this->assertClear();
        if (isset($this->classes[$user::class])) {
            return $this->classes[$user::class];
        }
        if ($guard !== null && isset($this->guards[$guard])) {
            return $this->guards[$guard];
        }
        if ($user instanceof Model) {
            return $user->getMorphClass();
        }
        // No model, and no guard that says where they come from. With one such provider there is no doubt.
        if (($guard === null || ! array_key_exists($guard, $this->guards)) && count($this->modelless) === 1) {
            return $this->modelless[0];
        }
        Container::getInstance()->make(FailureReporter::class)->trouble(new AuditException('A signed-in user of class ['.$user::class
            .'] cannot be told apart from another kind of person, so an audit entry names nobody. Say what it is in fancy-audit-log.person_types.'));

        return null;
    }

    private function assertClear(): void
    {
        if ($this->unclear) {
            throw new InvalidAuditConfiguration('The default guard has no user provider and auth.providers has several, so the audit log cannot know who a `user` is. Name one in fancy-audit-log.user_provider.');
        }
    }
}
