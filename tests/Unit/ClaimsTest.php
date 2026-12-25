<?php

declare(strict_types=1);

/** @return array<string, string> every file a reader of this package sees, by path */
function publishedFiles(): array
{
    $root = dirname(__DIR__, 2);
    $files = [];
    foreach (['README.md', 'AGENTS.md', 'CONTRIBUTING.md', 'CHANGELOG.md', 'composer.json', 'config/fancy-audit-log.php'] as $file) {
        $files[$file] = (string) file_get_contents("{$root}/{$file}");
    }
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$root}/src", FilesystemIterator::SKIP_DOTS)) as $file) {
        $files[substr(str_replace(DIRECTORY_SEPARATOR, '/', $file->getPathname()), strlen($root) + 1)] = (string) file_get_contents($file->getPathname());
    }

    return $files;
}

it('claims no more than the log can show', function (): void {
    $files = publishedFiles();
    expect(count($files))->toBeGreaterThan(50);
    $found = [];
    foreach ($files as $path => $text) {
        // Line breaks do not split a phrase.
        $text = (string) preg_replace('/[\s*\/]+/', ' ', $text);
        if (preg_match_all('/tamper[- ]?proof|tamper[- ]?evident|\bimmutab\w*|cannot be (?:changed|altered|modified|tampered)|unalterable|court[- ]?proof|legally binding|(?:gdpr|hipaa|soc ?2)[- ]compliant|guarantees?\b/i', $text, $m) > 0) {
            $found[$path] = $m[0];
        }
    }

    expect($found)->toBe([]);
});

it('names only classes and settings that exist', function (): void {
    $config = require dirname(__DIR__, 2).'/config/fancy-audit-log.php';
    foreach (['README.md', 'AGENTS.md', 'CONTRIBUTING.md', 'config/fancy-audit-log.php'] as $file) {
        $text = publishedFiles()[$file];
        preg_match_all('/FancyAuditLog(?:\\\\[A-Z]\w+)+/', $text, $classes);
        foreach (array_unique($classes[0]) as $class) {
            expect(class_exists($class) || interface_exists($class) || enum_exists($class))->toBeTrue("{$file} names {$class}");
        }
        preg_match_all('/`(?:fancy-audit-log\.)?((?:tenancy|redaction|erasure|prune|listeners)\.[a-z_]+)`/', $text, $settings);
        foreach (array_unique($settings[1]) as $setting) {
            expect(Illuminate\Support\Arr::has($config, $setting))->toBeTrue("{$file} names {$setting}");
        }
    }
});

it('keeps the numbers in its docs true', function (): void {
    expect(publishedFiles()['AGENTS.md'])->toContain('1 to '.FancyAuditLog\Limits::DEFAULTS['event'].' letters')
        ->and(array_map(fn ($o) => $o->value, FancyAuditLog\Outcome::cases()))->toEqualCanonicalizing(['succeeded', 'failed', 'refused', 'attempted']);
});
