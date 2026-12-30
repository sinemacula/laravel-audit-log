<?php

declare(strict_types = 1);

namespace Tests\Feature\Capture;

use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\AuditLog\Capture\ModelChangeDescriber;
use SineMacula\Laravel\AuditLog\Database\KeyTables;
use SineMacula\Laravel\AuditLog\Definitions\Enums\FieldHandling;
use SineMacula\Laravel\AuditLog\Events\AuditCaptureFailed;
use SineMacula\Laravel\AuditLog\Facades\AuditLog;
use SineMacula\Laravel\AuditLog\Records\AuditRecord;
use SineMacula\Laravel\AuditLog\Records\Reference;
use SineMacula\Laravel\AuditLog\Testing\FakeAuditStore;
use Tests\Concerns\CreatesWatchedModels;
use Tests\Fixtures\Capture\Models\PlainLine;
use Tests\Fixtures\Capture\Models\SealedLine;
use Tests\Fixtures\Capture\Models\WatchedInvoice;
use Tests\Fixtures\Capture\Models\WatchedInvoiceRevision;
use Tests\Fixtures\Contributors\TenantContributor;
use Tests\Fixtures\Privacy\RecordingExceptionHandler;
use Tests\TestCase;

/**
 * Feature tests for the tenant a watch names from the model, while a
 * contributor fills an ambient one.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(ModelChangeDescriber::class)]
final class WatchedTenantTest extends TestCase
{
    use CreatesWatchedModels;

    /** @var string The type of the tenant the watches name. */
    private const string TEAM = 'team';

    /** @var \SineMacula\Laravel\AuditLog\Testing\FakeAuditStore The store records reach. */
    private FakeAuditStore $fake;

    /**
     * Fake the store and keep what is reported.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->fake = AuditLog::fake();

        $this->app?->instance(ExceptionHandler::class, new RecordingExceptionHandler);
    }

    /**
     * Records of two tenants touched together are each stored under their own.
     *
     * @return void
     */
    public function testEachRecordIsStoredUnderItsOwnTenant(): void
    {
        $first  = WatchedInvoice::query()->create(['number' => 'INV-1', 'amount' => 7]);
        $second = WatchedInvoice::query()->create(['number' => 'INV-2', 'amount' => 8]);

        $this->fake->forget();

        $first->delete();
        $second->forceDelete();

        self::assertSame([[self::TEAM, '7'], [self::TEAM, '8']], $this->tenants());
    }

    /**
     * A deletion reads the stored attributes, never one set and not saved.
     *
     * @return void
     */
    public function testADeletionReadsTheStoredTenant(): void
    {
        $invoice = WatchedInvoice::query()->create(['number' => 'INV-1', 'amount' => 7]);

        $this->fake->forget();

        $invoice->setAttribute('amount', 8);
        $invoice->delete();

        self::assertSame([[self::TEAM, '7']], $this->tenants());
    }

    /**
     * An update that moves a model is stored under the tenant it moved to.
     *
     * @return void
     */
    public function testAnUpdateIsStoredUnderTheNewTenant(): void
    {
        $invoice = WatchedInvoice::query()->create(['number' => 'INV-1', 'amount' => 7]);

        $this->fake->forget();

        $invoice->update(['number' => 'INV-2', 'amount' => 8]);

        self::assertSame([[self::TEAM, '8']], $this->tenants());
    }

    /**
     * A closure returning `null` means no tenant, not the ambient one.
     *
     * @return void
     */
    public function testNullIsNoTenant(): void
    {
        WatchedInvoice::query()->create(['number' => 'INV-1', 'amount' => null]);

        self::assertSame([[null, null]], $this->tenants());
    }

    /**
     * A watch without a closure keeps the ambient tenant.
     *
     * @return void
     */
    public function testAWatchWithoutAClosureKeepsTheAmbientTenant(): void
    {
        PlainLine::query()->create(['description' => 'Widgets', 'quantity' => 7]);

        self::assertSame([[TenantContributor::TYPE, TenantContributor::ID]], $this->tenants());
    }

    /**
     * An encrypted field is sealed under a key of the tenant named.
     *
     * @return void
     */
    public function testTheKeyIsOfTheTenantNamed(): void
    {
        SealedLine::query()->create(['description' => 'Widgets', 'quantity' => 7]);

        $keys = DB::table(KeyTables::subjectKeysTable())->get(['tenant_type', 'tenant_id'])->all();

        self::assertEquals([(object) ['tenant_type' => self::TEAM, 'tenant_id' => '7']], $keys);
        self::assertSame([[self::TEAM, '7']], $this->tenants());
    }

    /**
     * A closure that throws fails its capture, and the change goes on.
     *
     * @return void
     */
    public function testAThrowingClosureFailsTheCapture(): void
    {
        $failures = [];

        Event::listen(AuditCaptureFailed::class, static function (AuditCaptureFailed $failure) use (&$failures): void {
            $failures[] = $failure->eventClass;
        });

        WatchedInvoiceRevision::query()->create(['number' => 'REV-1']);

        self::assertSame([WatchedInvoiceRevision::class], $failures);
        self::assertSame(0, $this->fake->count());
        self::assertSame(1, WatchedInvoiceRevision::query()->count());
    }

    /**
     * Fill an ambient tenant and watch each model, one without a closure.
     *
     * @param  mixed  $app
     * @return void
     */
    #[\Override]
    protected function defineEnvironment(mixed $app): void
    {
        parent::defineEnvironment($app);

        app()->booting(static function (): void {
            $team = static fn (string $column): \Closure => static function (array $attributes) use ($column): ?Reference {
                $id = $attributes[$column];

                return is_int($id) ? Reference::of(self::TEAM, $id) : null;
            };

            AuditLog::contribute(TenantContributor::class);
            AuditLog::watch(WatchedInvoice::class, as: 'invoice', fields: ['number'], tenant: $team('amount'));
            AuditLog::watch(SealedLine::class, as: 'sealed_line', fields: ['description' => FieldHandling::ENCRYPT], tenant: $team('quantity'));
            AuditLog::watch(WatchedInvoiceRevision::class, as: 'invoice_revision', fields: ['number'], tenant: $team('not_loaded'));
            AuditLog::watch(PlainLine::class, as: 'line', fields: ['description']);
        });
    }

    /**
     * The tenant of each record stored, oldest first, as its type and id.
     *
     * @return list<array{0: ?string, 1: ?string}>
     */
    private function tenants(): array
    {
        return array_map(static fn (AuditRecord $record): array => [$record->tenantType, $record->tenantId], $this->fake->recorded());
    }
}
