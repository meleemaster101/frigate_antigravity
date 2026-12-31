"""Peewee migrations -- 044_add_timeline_and_lpr_indexes.py.

Adds a composite index on timeline(camera, timestamp DESC) for /timeline and
/timeline/hourly queries, and a partial expression index on Event license plates.
"""

import peewee as pw

SQL = pw.SQL


def migrate(migrator, database, fake=False, **kwargs):
    migrator.sql(
        'CREATE INDEX IF NOT EXISTS "timeline_camera_timestamp" '
        'ON "timeline" ("camera", "timestamp" DESC)'
    )
    migrator.sql(
        'CREATE INDEX IF NOT EXISTS "event_recognized_license_plate" '
        'ON "event" ("camera", json_extract("data", \'$.recognized_license_plate\')) '
        "WHERE json_extract(\"data\", '$.recognized_license_plate') IS NOT NULL"
    )


def rollback(migrator, database, fake=False, **kwargs):
    migrator.sql('DROP INDEX IF EXISTS "event_recognized_license_plate"')
    migrator.sql('DROP INDEX IF EXISTS "timeline_camera_timestamp"')
