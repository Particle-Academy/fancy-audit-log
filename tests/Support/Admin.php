<?php

declare(strict_types=1);

namespace FancyAuditLog\Tests\Support;

use Illuminate\Foundation\Auth\User as Authenticatable;

/** Another kind of person, whose ids start at 1 as well. */
class Admin extends Authenticatable
{
    protected $guarded = [];

    protected $table = 'users';
}
