<?php

declare(strict_types=1);

use FancyAuditLog\Act;
use FancyAuditLog\Actor;
use FancyAuditLog\Draft;
use FancyAuditLog\Entry;
use FancyAuditLog\EntryBuilder;
use FancyAuditLog\HeadKeys;
use FancyAuditLog\InMemoryStore;
use FancyAuditLog\Limits;
use FancyAuditLog\Network;
use FancyAuditLog\Outcome;
use FancyAuditLog\PersonalValue;
use FancyAuditLog\Redactor;
use FancyAuditLog\Subject;
use FancyAuditLog\SystemClock;
use FancyAuditLog\Verifier;
use FancyHashChain\HashChain;
use ParticleAcademy\Conformance\Conformance;

/*
 * The audit/* suites, in fancy-conformance's file format, read by its own
 * loader. tests/fixtures/generate.py wrote them with the Python standard
 * library, from typed-out bodies; nothing in them came from this package.
 */
const AUDIT_FIXTURES = __DIR__.'/../fixtures';

/** Exact row counts, so a row lost on the way to the loader fails. */
const AUDIT_ROWS = ['audit/body' => 18, 'audit/personal' => 10, 'audit/redact' => 51, 'audit/verify' => 59];

/** @return array<string, array{array<string, mixed>}> */
function auditCases(string $suite): array
{
    $cases = Conformance::cases($suite, AUDIT_FIXTURES);

    return array_combine(array_column($cases, 'id'), array_map(fn (array $c): array => [$c], $cases));
}

function auditActor(?array $given): ?Actor
{
    return match ($given['kind'] ?? null) {
        null => null,
        'person' => Actor::person($given['type'], $given['id'], $given['name']),
        'agent' => Actor::agent($given['id']),
        'account' => Actor::account($given['id']),
        'system' => Actor::system($given['id']),
        'unknown' => Actor::unknown($given['reason'] ?? null),
    };
}

/** Objects as objects, so {} and [] stay apart. PHP cannot decode a key that starts with NUL that way, so that one is an array. */
function auditJson(string $json): array|stdClass
{
    return json_decode($json) ?? json_decode($json, true, 512, JSON_THROW_ON_ERROR);
}

it('has every row the generator wrote', function (string $suite, int $rows): void {
    expect(Conformance::cases($suite, AUDIT_FIXTURES))->toHaveCount($rows);
})->with(array_map(null, array_keys(AUDIT_ROWS), AUDIT_ROWS));

it('writes the exact body and hash', function (array $case): void {
    $in = $case['input'];
    $actor = auditActor($in['actor']);
    if ($in['onBehalfOf'] !== null) {
        $actor = Actor::agent($in['actor']['id'], auditActor($in['onBehalfOf']));
    }
    $limits = Limits::of();
    $builder = new EntryBuilder($limits, new Redactor($limits), $in['personTypes'], fn (string $slot): string => $in['salts'][$slot] ?? throw new RuntimeException("no salt for {$slot}"));
    $net = $in['network'];
    $draft = $builder->build(
        $in['id'], $in['chain'], Act::from($in['act']), $in['event'],
        $in['subject'] === null ? null : Subject::of($in['subject']['type'], $in['subject']['id']),
        auditJson($in['payload']), Outcome::from($in['outcome']), $actor,
        Network::of($net['ip']['value'], $net['userAgent']['value'], recordIp: $net['ip']['state'] !== 'off', recordUserAgent: $net['userAgent']['state'] !== 'off'),
        new DateTimeImmutable($in['at']), $in['approval']['id'] ?? null, $in['corrects'],
        array_map(fn (array $p): Subject => Subject::of($p['type'], $p['id']), $in['whose']),
    );
    // Through the inbox's stored form and back, as a real entry goes.
    $row = Entry::seal(Draft::fromRow($draft->toRow()), $in['seq'], $in['previous'], new DateTimeImmutable($in['sealedAt']), $in['approval']);

    expect($row['body'])->toBe($case['expected']['body'])
        ->and($row['hash'])->toBe($case['expected']['hash'])
        // The formula is the shared package's, although the stored text is what is hashed here.
        ->and($row['hash'])->toBe(HashChain::hashOf($in['previous'], json_decode($row['body'])));
})->with(fn () => auditCases('audit/body'));

it('digests a personal value with its salt and slot', function (array $case): void {
    $in = $case['input'];

    expect(PersonalValue::digest($in['slot'], PersonalValue::encode(json_decode($in['value'])), $in['salt']))->toBe($case['expected']);
})->with(fn () => auditCases('audit/personal'));

it('redacts, measures and takes personal values out', function (array $case): void {
    $result = new Redactor(Limits::of(), $case['input']['notSecret'])->payload(auditJson($case['input']['payload']));

    // The fixture shows the payload with personal values replaced, and those values beside it.
    expect(PersonalValue::encode($result->payload))->toBe($case['expected']['payload'])
        ->and($result->redacted)->toBe($case['expected']['redacted'])
        ->and(array_map(PersonalValue::encode(...), $result->personal))->toBe($case['expected']['personal']);
})->with(fn () => auditCases('audit/redact'));

it('names the worst problem in each stored chain', function (array $case): void {
    $in = $case['input'];
    $verifier = new Verifier(InMemoryStore::of($in['chains'], $in['entries'], $in['personal']), new HeadKeys((string) hex2bin($in['key'])), new SystemClock, Limits::of(['verify_page' => 2]));
    $reports = array_map(fn ($r): array => ['chain' => $r->chain, 'ok' => $r->ok, 'checked' => $r->checked, 'problem' => $r->problem, 'seq' => $r->problemSeq], $verifier->all());

    expect($reports)->toBe($case['expected']);
})->with(fn () => auditCases('audit/verify'));
