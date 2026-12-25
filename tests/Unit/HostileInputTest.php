<?php

declare(strict_types=1);

use FancyAuditLog\Act;
use FancyAuditLog\Actor;
use FancyAuditLog\AuditRefused;
use FancyAuditLog\Chains;
use FancyAuditLog\EntryBuilder;
use FancyAuditLog\InvalidAuditConfiguration;
use FancyAuditLog\Limits;
use FancyAuditLog\Network;
use FancyAuditLog\Outcome;
use FancyAuditLog\PersonalValue;
use FancyAuditLog\Redactor;
use FancyAuditLog\Subject;
use FancyAuditLog\Text;

function hostileBuild(string $event = 'a.b', ?Subject $subject = null, array|stdClass $payload = [], ?Actor $actor = null, Act $act = Act::Action): FancyAuditLog\Draft
{
    $limits = Limits::of();

    return new EntryBuilder($limits, new Redactor($limits))->build(EntryBuilder::newId(), 't:1', $act, $event, $subject, $payload,
        Outcome::Succeeded, $actor ?? Actor::unknown(), Network::none(), new DateTimeImmutable('2026-12-24T00:00:00Z'));
}

it('refuses huge input without using much memory', function (Closure $make, string $marker): void {
    $payload = $make();
    $before = memory_get_usage();
    memory_reset_peak_usage();
    $result = auditRedact($payload);

    expect($result->payload)->toBe($marker)
        ->and(memory_get_peak_usage() - $before)->toBeLessThan(2_000_000);
})->with([
    'a 50 MB string' => [fn () => ['note' => str_repeat('a', 50_000_000)], '[too large: string of 50000000 bytes, limit 2048 characters]'],
    'a million keys' => [fn () => array_fill(0, 1_000_000, 1), '[too large: more than 100 keys]'],
    'a million keys further down' => [fn () => ['a' => array_fill_keys(range(1, 1_000_000), 1)], '[too large: more than 100 keys]'],
    '10,000 levels' => [function (): array {
        $deep = 1;
        for ($i = 0; $i < 10_000; $i++) {
            $deep = ['a' => $deep];
        }

        return $deep;
    }, '[too large: more than 8 levels]'],
    'a 50 MB key' => [fn () => [str_repeat('k', 50_000_000) => 1], '[too large: string of 50000000 bytes, limit 2048 characters]'],
]);

it('survives a payload that contains itself', function (): void {
    $loop = ['a' => 1];
    $loop['self'] = &$loop;

    expect(auditRedact($loop)->payload)->toBe('[too large: more than 8 levels]');
});

it('refuses objects, and says where without saying what', function (mixed $value): void {
    expect(fn () => auditRedact(['a' => ['b' => $value]]))->toThrow(AuditRefused::class, 'a.b');
})->with([[new ArrayObject(['x' => 'whsec_abc'])], [new DateTimeImmutable()], [Outcome::Failed], [STDIN]]);

it('replaces invalid UTF-8 and NUL in every text', function (): void {
    $bad = "a\xFFb\0c";
    $draft = hostileBuild(subject: Subject::of('invoice', $bad), payload: [$bad => $bad, "\0k" => 1], actor: Actor::person('user', $bad, $bad));
    $row = $draft->toRow();

    expect(mb_check_encoding($row['fields'].$row['personal'], 'UTF-8'))->toBeTrue()
        ->and($draft->fields['subject']['id'])->toBe("a\u{FFFD}b\u{FFFD}c")
        ->and($draft->personal[0]->personId)->toBe("a\u{FFFD}b\u{FFFD}c")
        ->and((array) $draft->fields['payload'])->toHaveKeys(["a\u{FFFD}b\u{FFFD}c", "\u{FFFD}k"])
        ->and($row['fields'].$row['personal'])->not->toContain("\0");
});

it('keeps hidden characters for the viewer to show', function (): void {
    $odd = "a\u{202E}b\u{E0041}c\u{200B}";
    $draft = hostileBuild(subject: Subject::of('invoice', $odd), payload: ['k'.$odd => $odd]);

    expect($draft->fields['subject']['id'])->toBe($odd)->and((array) $draft->fields['payload'])->toBe(['k'.$odd => $odd]);
});

it('refuses event names that are reserved, empty, too long or not names', function (string $event): void {
    expect(fn () => hostileBuild($event))->toThrow(AuditRefused::class);
})->with(['audit_log.pruned', 'AUDIT_LOG.pruned', 'audit_log.anything', '', ' a', "a\n", "a\u{202E}b", "a\0", str_repeat('a', 97), 'sk_live_abcdef']);

it('never repeats a refused value in the message', function (): void {
    foreach ([fn () => hostileBuild('ghp_supersecret'), fn () => hostileBuild(subject: Subject::of('ghp_supersecret!', '1')),
        fn () => hostileBuild(subject: Subject::of('invoice', str_repeat('ghp_supersecret', 100)))] as $try) {
        try {
            $try();
            $this->fail('nothing was refused');
        } catch (AuditRefused $e) {
            expect($e->getMessage())->not->toContain('supersecret');
        }
    }
    expect(EntryBuilder::nameable('ghp_supersecret'))->toBe('not an event name')->and(EntryBuilder::nameable('invoice.paid'))->toBe('invoice.paid');
});

it('refuses the type an erased value is filed under', function (): void {
    expect(fn () => hostileBuild(actor: Actor::person(PersonalValue::ERASED, '1')))->toThrow(AuditRefused::class);
});

it('replaces a secret put in an id, a name or a user agent', function (): void {
    $draft = hostileBuild(subject: Subject::of('invoice', 'whsec_1'), actor: Actor::person('user', '7', 'sk_live_1'));

    expect($draft->fields['subject']['id'])->toBe('[redacted]')->and($draft->toRow()['personal'])->not->toContain('sk_live_1');
});

it('lets the app redact more, and never less', function (): void {
    $seen = [];
    $rule = new class($seen) implements FancyAuditLog\RedactionRule
    {
        public function __construct(public array &$seen) {}

        public function shouldRedact(string $path, string $key, mixed $value): bool
        {
            $this->seen[$path] = $value;

            return $key === 'salary';
        }
    };
    $result = auditRedact(['token' => 'raw', 'job' => ['salary' => 5, 'title' => 'x']], rule: $rule);

    expect(json_encode($result->payload))->toBe('{"token":"[redacted]","job":{"salary":"[redacted]","title":"x"}}')
        ->and($result->redacted)->toBe(['job.salary', 'token'])
        ->and(json_encode($seen))->not->toContain('raw');
});

it('replaces the whole payload when the app rule throws', function (): void {
    $rule = new class implements FancyAuditLog\RedactionRule
    {
        public function shouldRedact(string $path, string $key, mixed $value): bool
        {
            throw new LogicException("cannot handle {$value}");
        }
    };
    $result = auditRedact(['a' => 'private thing'], rule: $rule);

    expect($result->payload)->toBe('[redacted]')->and($result->ruleFailure)->toBe('LogicException');
});

it('accepts only tenant ids that name one tenant', function (string|int $tenant, ?string $chain): void {
    $chain === null
        ? expect(fn () => Chains::tenant($tenant))->toThrow(AuditRefused::class)
        : expect(Chains::tenant($tenant))->toBe($chain);
})->with([['', null], [' ', null], ['a ', null], ["a\0", null], ["a\xFF", null], [str_repeat('a', 192), null],
    ['0', 't:0'], [0, 't:0'], ['*', 't:*'], ['platform', 't:platform'], ['unassigned', 't:unassigned'], ['t:1', 't:t:1']]);

it('refuses a limit that is not a positive number', function (mixed $value): void {
    expect(fn () => Limits::of(['payload_bytes' => $value]))->toThrow(InvalidAuditConfiguration::class);
})->with([0, -1, '0', '-5', 1.5, null, '', 'many', true]);

it('refuses unknown limits, impossible pages and widths beyond the column', function (array $limits): void {
    expect(fn () => Limits::of($limits))->toThrow(InvalidAuditConfiguration::class);
})->with([[['payload_byte' => 5]], [['page' => 500]], [['subject_id' => 192]], [['event' => 192]]]);

it('takes digits from the environment', function (): void {
    expect(Limits::of(['page' => '25'])->page)->toBe(25);
});

it('prints decimals as ECMAScript does', function (float $number, string $text): void {
    expect(Text::decimal($number))->toBe($text);
})->with([[0.1, '0.1'], [-0.0, '0'], [1.0, '1'], [0.1 + 0.2, '0.30000000000000004'], [1e21, '1e+21'], [1.5e21, '1.5e+21'], [123456789012345680000.0, '123456789012345680000'],
    [1e-6, '0.000001'], [1e-7, '1e-7'], [-1.25e-9, '-1.25e-9'], [5e-324, '5e-324'], [PHP_FLOAT_MAX, '1.7976931348623157e+308'], [NAN, 'NaN'], [-INF, '-Infinity']]);

it('records an address only when it is one', function (): void {
    expect(Network::of('not-an-ip', 'x')->ipState)->toBe('none')
        ->and(Network::of('203.0.113.7', '')->userAgentState)->toBe('none')
        ->and(Network::of('203.0.113.7', 'x', recordIp: false)->ipState)->toBe('off')
        ->and(Network::of('203.0.113.7', 'x', recordIp: false)->ip)->toBeNull()
        ->and(Network::of(null, "a\r\nb".str_repeat('c', 600))->userAgent)->toBe('ab'.str_repeat('c', 508));
});
