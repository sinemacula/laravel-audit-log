<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\AuditLog\Testing;

use Carbon\CarbonImmutable;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\DB;
use SineMacula\Laravel\AuditLog\Database\InstallationIdentity;
use SineMacula\Laravel\AuditLog\Database\IntegrityTables;
use SineMacula\Laravel\AuditLog\Database\LifecycleTables;
use SineMacula\Laravel\AuditLog\Database\StorageConnection;

/**
 * Puts back the rows the package's migrations seed, for tests that truncate the
 * database; a row already there is left as it is.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class AuditLogSeeder extends Seeder
{
    /**
     * Insert the installation id and the lifecycle lock's row where missing.
     *
     * @return void
     *
     * @throws \InvalidArgumentException
     * @throws \JsonException
     */
    public function run(): void
    {
        $connection = DB::connection(StorageConnection::name());

        $connection->table(IntegrityTables::stateTable())->insertOrIgnore(InstallationIdentity::row(CarbonImmutable::now()));
        $connection->table(LifecycleTables::lockTable())->insertOrIgnore(['id' => 1, 'token' => null, 'locked_at' => null]);
    }
}
