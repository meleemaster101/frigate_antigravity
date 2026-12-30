"""Peewee migrations -- 043_add_revoked_tokens_and_review_indexes.py.

Persists revoked JWT digests across restarts and adds composite indexes on
reviewsegment for camera-scoped time queries.
"""

import peewee as pw

SQL = pw.SQL


def migrate(migrator, database, fake=False, **kwargs):
    migrator.sql(
        'CREATE TABLE IF NOT EXISTS "revokedtoken" ('
        '"token_digest" VARCHAR(64) NOT NULL PRIMARY KEY, '
        '"expires_at" INTEGER NOT NULL'
        ")"
    )
    migrator.sql(
        'CREATE INDEX IF NOT EXISTS "revokedtoken_expires_at" '
        'ON "revokedtoken" ("expires_at")'
    )
    migrator.sql(
        'CREATE INDEX IF NOT EXISTS "reviewsegment_camera_end_time" '
        'ON "reviewsegment" ("camera", "end_time")'
    )
    migrator.sql(
        'CREATE INDEX IF NOT EXISTS "reviewsegment_camera_start_time" '
        'ON "reviewsegment" ("camera", "start_time")'
    )


def rollback(migrator, database, fake=False, **kwargs):
    migrator.sql('DROP INDEX IF EXISTS "reviewsegment_camera_start_time"')
    migrator.sql('DROP INDEX IF EXISTS "reviewsegment_camera_end_time"')
    migrator.sql('DROP INDEX IF EXISTS "revokedtoken_expires_at"')
    migrator.sql('DROP TABLE IF EXISTS "revokedtoken"')
