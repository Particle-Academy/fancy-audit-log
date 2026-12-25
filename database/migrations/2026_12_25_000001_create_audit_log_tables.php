<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function getConnection(): ?string
    {
        return config('fancy-audit-log.connection');
    }

    public function up(): void
    {
        $schema = Schema::connection($this->getConnection());
        // MySQL compares text without regard to case by default, which would make tenants `Acme` and `acme` one chain.
        $exact = in_array($schema->getConnection()->getDriverName(), ['mysql', 'mariadb'], true) ? 'utf8mb4_bin' : null;
        $text = static fn (Blueprint $t, string $column, int $length) => $exact === null
            ? $t->string($column, $length) : $t->string($column, $length)->charset('utf8mb4')->collation($exact);
        $long = static fn (Blueprint $t, string $column) => $exact === null
            ? $t->longText($column) : $t->longText($column)->charset('utf8mb4')->collation($exact);

        $schema->create('audit_log_chains', function (Blueprint $t) use ($text): void {
            $text($t, 'chain', 200)->primary();
            // Written first by every sealer, so that a second one waits.
            $t->unsignedBigInteger('turn')->default(0);
            $t->unsignedBigInteger('last_seq');
            $t->char('last_hash', 64);
            $t->string('mac', 64);
            $t->unsignedBigInteger('pruned_seq')->default(0);
            $t->unsignedBigInteger('verified_seq')->nullable();
            $t->char('verified_hash', 64)->nullable();
            $t->string('verified_at', 32)->nullable();
            $t->string('verified_full_at', 32)->nullable();
            $t->string('verified_problem', 32)->nullable();
            $t->unsignedBigInteger('verified_problem_seq')->nullable();
            $t->string('verified_mac', 64)->nullable();
        });

        $schema->create('audit_log_inbox', function (Blueprint $t) use ($text, $long): void {
            // Signed: MySQL would otherwise hold numbers that PHP cannot.
            $t->bigInteger('position')->autoIncrement();
            $t->char('id', 32)->unique();
            $text($t, 'chain', 200);
            $t->string('saved_at', 32);
            $long($t, 'fields');
            $long($t, 'personal');
            // Keyed, over everything above: this table is where an entry is still outside the chain.
            $t->string('mac', 64);
            // Why the sealer would not take it, and the entry that records what an operator did about it.
            $t->string('refused', 32)->nullable();
            $t->char('resolved_by', 32)->nullable();
            $t->index(['chain', 'position']);
            $t->index(['refused', 'position']);
        });

        $schema->create('audit_log_entries', function (Blueprint $t) use ($text, $long): void {
            $text($t, 'chain', 200);
            $t->unsignedBigInteger('seq');
            $t->char('id', 32)->unique();
            $t->string('act', 16);
            $text($t, 'event', 191);
            $t->string('outcome', 16);
            $t->string('at', 32);
            $t->string('sealed_at', 32);
            $t->string('actor_kind', 16);
            $text($t, 'actor_id', 191)->nullable();
            $text($t, 'subject_type', 191)->nullable();
            $text($t, 'subject_id', 191)->nullable();
            $t->char('corrects', 32)->nullable();
            // Text and not JSON: a JSON type may reorder keys, and these exact bytes are what is hashed.
            $long($t, 'body');
            $t->char('prev_hash', 64);
            $t->char('hash', 64);
            // Keyed: proves one entry without walking its chain, for a link to an approval.
            $t->string('mac', 64);
            $t->primary(['chain', 'seq']);
            $t->index(['chain', 'event', 'seq'], 'audit_log_entries_event');
            $t->index(['chain', 'at'], 'audit_log_entries_at');
            $t->index(['chain', 'subject_type', 'subject_id', 'seq'], 'audit_log_entries_subject');
            $t->index(['corrects'], 'audit_log_entries_corrects');
            $t->index(['at', 'id'], 'audit_log_entries_across');
        });

        $schema->create('audit_log_personal', function (Blueprint $t) use ($text, $long): void {
            $t->id();
            $text($t, 'chain', 200);
            $t->unsignedBigInteger('seq');
            $t->char('entry_id', 32);
            $long($t, 'slot');
            $long($t, 'value')->nullable();
            $t->char('salt', 64)->nullable();
            $text($t, 'person_type', 191)->nullable();
            $text($t, 'person_id', 191)->nullable();
            $t->char('erased_by', 32)->nullable();
            $t->index(['chain', 'seq'], 'audit_log_personal_entry');
            $t->index(['chain', 'person_type', 'person_id', 'seq'], 'audit_log_personal_person');
            $t->index(['person_type', 'person_id'], 'audit_log_personal_chains');
        });

        // Who was erased, as a keyed hash that names nobody, so that an entry sealed late is cleared too.
        $schema->create('audit_log_erased', function (Blueprint $t) use ($text): void {
            $t->char('who', 64)->primary();
            $t->string('erased_at', 32);
            $text($t, 'pseudonym', 191)->nullable();
            $t->string('mac', 64);
        });
    }

    public function down(): void
    {
        foreach (['erased', 'personal', 'entries', 'inbox', 'chains'] as $table) {
            Schema::connection($this->getConnection())->dropIfExists("audit_log_{$table}");
        }
    }
};
