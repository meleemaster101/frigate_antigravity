"""Peewee migrations -- 045_add_previews_and_user_review_indexes.py.

Adds a composite index on previews(camera, start_time, end_time) to eliminate
full table scans on /preview queries and cleanup, and an index on
userreviewstatus(review_segment_id) to speed up review deletion and cleanup.
"""

import peewee as pw

SQL = pw.SQL


def migrate(migrator, database, fake=False, **kwargs):
    migrator.sql(
        'CREATE INDEX IF NOT EXISTS "previews_camera_start_time_end_time" '
        'ON "previews" ("camera", "start_time", "end_time")'
    )
    migrator.sql(
        'CREATE INDEX IF NOT EXISTS "userreviewstatus_review_segment" '
        'ON "userreviewstatus" ("review_segment_id")'
    )


def rollback(migrator, database, fake=False, **kwargs):
    migrator.sql('DROP INDEX IF EXISTS "userreviewstatus_review_segment"')
    migrator.sql('DROP INDEX IF EXISTS "previews_camera_start_time_end_time"')
