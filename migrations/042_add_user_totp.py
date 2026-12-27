"""Peewee migrations -- 042_add_user_totp.py."""

import peewee as pw

SQL = pw.SQL


def migrate(migrator, database, fake=False, **kwargs):
    migrator.sql(
        'ALTER TABLE "user" ADD COLUMN "totp_enabled" INTEGER NOT NULL DEFAULT 0'
    )
    migrator.sql('ALTER TABLE "user" ADD COLUMN "totp_secret" TEXT NULL')
    migrator.sql('ALTER TABLE "user" ADD COLUMN "totp_recovery_codes" TEXT NULL')
    migrator.sql('ALTER TABLE "user" ADD COLUMN "totp_last_step" INTEGER NULL')


def rollback(migrator, database, fake=False, **kwargs):
    migrator.sql('ALTER TABLE "user" DROP COLUMN "totp_last_step"')
    migrator.sql('ALTER TABLE "user" DROP COLUMN "totp_recovery_codes"')
    migrator.sql('ALTER TABLE "user" DROP COLUMN "totp_secret"')
    migrator.sql('ALTER TABLE "user" DROP COLUMN "totp_enabled"')
