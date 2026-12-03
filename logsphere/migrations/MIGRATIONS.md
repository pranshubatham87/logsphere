# Migrations

Alembic, configured by `alembic.ini` (repository root). The URL is read from
`LOGSPHERE_DATABASE_URL` / `.env` (no secret key needed) or `-x url=...`.

    alembic upgrade head              # apply everything (safe to repeat and to run concurrently)
    alembic downgrade -1              # undo the last revision
    alembic current / history
    alembic revision --autogenerate -m "what changed"   # then review and freeze the types
    alembic upgrade head --sql        # print SQL instead of running it

From Python: `logsphere.migrations.runner.upgrade(url)`.

Revisions: `0001` baseline (tables of `Database.create_schema` before MFA), `0002` email
verification, MFA and personal access tokens. Other components (alerting, usage) add
their own revisions on top; their tables join `Base.metadata` through
`logsphere.common.orm.import_all_tables()`.

Concurrency: one transaction per run. SQLite: BEGIN IMMEDIATE, the second process waits
then sees head. PostgreSQL: advisory lock shared with `create_schema`.

Existing databases made by `create_schema`: it only creates missing tables and never
alters columns. A database from before 0002 needs `alembic stamp 0001` then
`alembic upgrade head` (adds `users.verified_at` and the new tables). A database created
by the current `create_schema` already matches head: `alembic stamp head`.
Do not mix: use either `create_schema` or migrations for a given database going forward.

Rules for revisions: no imports from the application (types are written out), name every
constraint and index, test upgrade and downgrade (tests/control_plane/test_migrations.py).
