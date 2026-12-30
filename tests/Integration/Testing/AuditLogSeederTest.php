<?php

declare(strict_types = 1);

namespace Tests\Integration\Testing;

use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\AuditLog\Database\InstallationIdentity;
use SineMacula\Laravel\AuditLog\Testing\AuditLogSeeder;
use Tests\TestCase;

/**
 * Integration tests for restoring the rows the migrations seed, on a storage
 * connection and table names of the application's choosing.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(AuditLogSeeder::class)]
final class AuditLogSeederTest extends TestCase
{
    /** @var string The connection the package's tables live on. */
    private const string STORAGE = 'audit_store';

    /** @var string The configured state table. */
    private const string STATE = 'custom_state';

    /** @var string The configured lock table. */
    private const string LOCK = 'custom_lock';

    /**
     * Emptied tables are left as a fresh migration leaves them.
     *
     * @return void
     */
    public function testRestoresTheSeededRows(): void
    {
        $lock = $this->rows(self::LOCK);

        self::assertCount(1, $lock);

        $this->addProgress();
        $this->emptyTables();
        $this->seed(AuditLogSeeder::class);

        self::assertSame($lock, $this->rows(self::LOCK));
        self::assertSame([InstallationIdentity::NAME], array_column($this->rows(self::STATE), 'name'));

        app(InstallationIdentity::class)->check();
    }

    /**
     * Rows already there are kept, a held lock and sealing progress included.
     *
     * @return void
     */
    public function testLeavesExistingRowsAlone(): void
    {
        $this->addProgress();

        DB::connection(self::STORAGE)->table(self::LOCK)->update(['token' => 'held', 'locked_at' => '2026-11-01 00:00:00.123456']);

        $lock  = $this->rows(self::LOCK);
        $state = $this->rows(self::STATE);

        $this->seed(AuditLogSeeder::class);
        $this->seed(AuditLogSeeder::class);

        self::assertSame($lock, $this->rows(self::LOCK));
        self::assertSame($state, $this->rows(self::STATE));
    }

    /**
     * Each run makes two queries, whether or not the rows are missing.
     *
     * @return void
     */
    public function testMakesTwoQueries(): void
    {
        $this->emptyTables();

        self::assertSame(2, $this->queriesOfASeed());
        self::assertSame(2, $this->queriesOfASeed());
    }

    /**
     * Put the package's tables on a connection of their own, under other names.
     *
     * @param  mixed  $app
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    #[\Override]
    protected function defineEnvironment(mixed $app): void
    {
        parent::defineEnvironment($app);

        assert($app instanceof Application);

        $config  = $app->make(ConfigRepository::class);
        $testing = $config->array('database.connections.' . self::CONNECTION);

        $config->set('database.connections.' . self::STORAGE, [...$testing, 'prefix' => 'store_']);
        $config->set('audit-log.storage.connection', self::STORAGE);
        $config->set('audit-log.integrity.state_table', self::STATE);
        $config->set('audit-log.lifecycle.lock_table', self::LOCK);
    }

    /**
     * Store sealing progress beside the installation id.
     *
     * @return void
     */
    private function addProgress(): void
    {
        DB::connection(self::STORAGE)->table(self::STATE)->insert([
            'name'       => 'progress',
            'value'      => '{}',
            'updated_at' => '2026-11-01 00:00:00.123456',
        ]);
    }

    /**
     * Empty both tables; `truncate()` needs an autoincrement table on SQLite.
     *
     * @return void
     */
    private function emptyTables(): void
    {
        DB::connection(self::STORAGE)->table(self::STATE)->delete();
        DB::connection(self::STORAGE)->table(self::LOCK)->delete();
    }

    /**
     * Run the seeder and count its queries.
     *
     * @return int
     */
    private function queriesOfASeed(): int
    {
        $connection = DB::connection(self::STORAGE);

        $connection->flushQueryLog();
        $connection->enableQueryLog();

        $this->seed(AuditLogSeeder::class);

        return count($connection->getQueryLog());
    }

    /**
     * Every row of the table, each as an array.
     *
     * @phpcsSuppress SlevomatCodingStandard.TypeHints.DisallowMixedTypeHint
     *
     * @param  string  $table
     * @return list<array<string, mixed>>
     */
    private function rows(string $table): array
    {
        return array_values(DB::connection(self::STORAGE)->table($table)->get()->map(static fn (\stdClass $row): array => (array) $row)->all());
    }
}
