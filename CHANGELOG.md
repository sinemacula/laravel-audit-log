# Changelog

## [0.3.1](https://github.com/sinemacula/laravel-audit-log/compare/v0.3.0...v0.3.1) (2026-12-30)


### Bug Fixes

* create a key on the test's connection at any transaction depth ([#126](https://github.com/sinemacula/laravel-audit-log/issues/126)) ([007f15d](https://github.com/sinemacula/laravel-audit-log/commit/007f15d4eba8f08bc5b3a097f2b1e3aba46ef5d2))

## [0.3.0](https://github.com/sinemacula/laravel-audit-log/compare/v0.2.0...v0.3.0) (2026-12-30)


### Features

* add AuditLogSeeder to restore the rows migrations seed ([#120](https://github.com/sinemacula/laravel-audit-log/issues/120)) ([73896de](https://github.com/sinemacula/laravel-audit-log/commit/73896de327c5784ffa5c4033cb9bf63c84336b81))
* name a watched model's tenant and list the watched models ([#123](https://github.com/sinemacula/laravel-audit-log/issues/123)) ([e379ba7](https://github.com/sinemacula/laravel-audit-log/commit/e379ba71306153eb1d9996e8a7eba2af86035c78))

## [0.2.0](https://github.com/sinemacula/laravel-audit-log/compare/v0.1.0...v0.2.0) (2026-11-24)


### Features

* add require_explicit_keys to refuse keys derived from app.key ([#106](https://github.com/sinemacula/laravel-audit-log/issues/106)) ([fead934](https://github.com/sinemacula/laravel-audit-log/commit/fead93417076736c49f5dc768dec87d196ad26fa))

## 0.1.0 (2026-11-21)

First release. Event-driven audit logging for Laravel: who did what, to what, on whose behalf and from where, as
append-only database rows behind a storage contract.

### Features

* an audit record model with defined event codes
* automatic capture of Laravel's authentication events, and one call to record anything else
* mappers for other packages' events, including bulk operations
* a recorder with ambient context: guard, session, client and correlation id
* database storage with per-row integrity, integrity seals, anchors and verification
* a write path that stores records as they are written or delivers them through a transactional outbox
* a read path with access control
* redaction, data minimisation, privacy and erasure
* retention, pruning and import
* freshness monitoring and production checks
