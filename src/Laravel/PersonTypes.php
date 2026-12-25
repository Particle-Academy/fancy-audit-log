<?php

declare(strict_types=1);

namespace FancyAuditLog\Laravel;

use FancyAuditLog\Actor;
use FancyAuditLog\Subject;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Eloquent\Model;

/**
 * One word per kind of person, so that the same user is the same person as an
 * actor, a subject and in an erasure. The default guard's model is `user`; the
 * model of any other auth provider goes by its provider's name, because user 1
 * and admin 1 are two people.
 */
final readonly class PersonTypes
{
    public const USER = 'user';

    public function __construct(private Repository $config) {}

    /** @return list<string> */
    public function all(): array
    {
        return array_values(array_unique([...(array) $this->config->get('fancy-audit-log.person_types', []), self::USER, ...array_values($this->models())]));
    }

    public function actor(Authenticatable $user): Actor
    {
        // isset() and not a read: a strict model throws for an attribute it does not have.
        $name = isset($user->name) && is_string($user->name) ? $user->name : null;

        return Actor::person($this->typeOf($user), (string) $user->getAuthIdentifier(), $name);
    }

    public function subject(Subject|Model|Authenticatable|null $subject): ?Subject
    {
        if ($subject === null) {
            return null;
        }
        if ($subject instanceof Subject) {
            foreach ($this->models() as $class => $type) {
                if ($subject->id !== null && in_array($subject->type, [$class, new $class()->getMorphClass()], true)) {
                    return Subject::of($type, $subject->id);
                }
            }

            return $subject;
        }

        return $subject instanceof Authenticatable
            ? Subject::of($this->typeOf($subject), (string) $subject->getAuthIdentifier())
            : Subject::of($this->typeOf($subject), (string) $subject->getKey());
    }

    private function typeOf(object $model): string
    {
        foreach ($this->models() as $class => $type) {
            if ($model instanceof $class) {
                return $type;
            }
        }

        return $model instanceof Model && ! $model instanceof Authenticatable ? $model->getMorphClass() : self::USER;
    }

    /** @return array<class-string<Model>, string> */
    private function models(): array
    {
        $default = $this->config->get('auth.guards.'.$this->config->get('auth.defaults.guard').'.provider');
        $providers = (array) $this->config->get('auth.providers', []);
        // The default provider first, so that a model two providers share is `user`.
        uksort($providers, static fn ($a, $b): int => ($b === $default) <=> ($a === $default));
        $models = [];
        foreach ($providers as $name => $provider) {
            $class = $provider['model'] ?? null;
            if (is_string($class) && is_subclass_of($class, Model::class)) {
                $models[$class] ??= $name === $default ? self::USER : (string) $name;
            }
        }

        return $models;
    }
}
