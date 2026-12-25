<?php

declare(strict_types=1);

namespace FancyAuditLog\Tests\Support;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    public $timestamps = false;

    protected $guarded = [];

    protected $table = 'users';
}
