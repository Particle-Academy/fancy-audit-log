<?php

declare(strict_types=1);

use FancyAuditLog\Tests\Support\TestApp;
use Illuminate\Support\Facades\DB;

it('gives every entry one number when several processes write at once', function (): void {
    [$writers, $entries] = [4, 40];
    $dir = sys_get_temp_dir();
    $go = tempnam($dir, 'go');
    unlink($go);
    $file = TestApp::driver() === 'sqlite' ? tempnam($dir, 'audit') : null;
    if ($file !== null) {
        putenv("AUDIT_TEST_SQLITE={$file}");
    }
    $running = [];
    try {
        auditApp();
        for ($w = 1; $w <= $writers; $w++) {
            // Errors go to a file, so that a full pipe cannot stop a writer.
            $errors = tempnam($dir, 'err');
            $process = proc_open([PHP_BINARY, dirname(__DIR__).'/Support/writer.php', "w{$w}", (string) $entries, $go], [1 => ['pipe', 'w'], 2 => ['file', $errors, 'w']], $pipes);
            $running[] = [$process, $pipes[1], $errors];
        }
        foreach ($running as [, $out, $errors]) {
            expect(fgets($out))->toBe("ready\n", (string) file_get_contents($errors));
        }
        touch($go);
        $ids = [];
        foreach ($running as [$process, $out, $errors]) {
            $said = json_decode((string) stream_get_contents($out), true);
            fclose($out);
            expect(proc_close($process))->toBe(0, (string) file_get_contents($errors))
                // Nothing may need a second try: the lock alone has to order the writers.
                ->and($said['reported'])->toBe([]);
            $ids = [...$ids, ...$said['ids']];
        }

        expect($ids)->toHaveCount($writers * $entries)->not->toContain(null)
            ->and(DB::table('audit_log_inbox')->count())->toBe(0)
            ->and(DB::table('audit_log_entries')->where('event', 'like', 'writer.%')->pluck('id')->all())->toEqualCanonicalizing($ids);
        foreach (DB::table('audit_log_chains')->pluck('chain') as $chain) {
            $seqs = array_map(intval(...), DB::table('audit_log_entries')->where('chain', $chain)->orderBy('seq')->pluck('seq')->all());
            expect($seqs)->toBe(range(1, count($seqs)));
        }
        expect(auditProblems())->toHaveCount(6)->and(array_filter(auditProblems()))->toBe([]);
    } finally {
        foreach ($running as [$process, , $errors]) {
            if (is_resource($process)) {
                proc_terminate($process);
                proc_close($process);
            }
            unlink($errors);
        }
        @unlink($go);
        if ($file !== null) {
            putenv('AUDIT_TEST_SQLITE');
            DB::purge();
            unlink($file);
        }
    }
});
