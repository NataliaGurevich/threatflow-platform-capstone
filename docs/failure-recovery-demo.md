# Failure and recovery demonstration

## Purpose

This demonstration proves that ThreatFlow is repeatable and fails safely. It uses local
fixtures and disposable PostgreSQL containers; it does not call NVD, CISA, FIRST, GitHub or
AWS and does not mutate the development database.

## One-command verification

From the repository root:

```bash
./scripts/run-capstone-demo.sh
```

The command performs:

1. Ruff static checks.
2. Unit tests for exact Raw bytes, duplicate storage, corrupt payload rejection, incomplete
   source detection and watcher retry behavior.
3. PostgreSQL Testcontainers tests for idempotent upserts, stale-update prevention,
   transaction rollback and replay. These are skipped with a clear `NOT VERIFIED` result if
   Docker is unavailable.
4. Airflow-independent orchestration tests.
5. Docker Compose configuration validation.

To also verify the already-running local control plane and BI service:

```bash
./scripts/run-capstone-demo.sh --with-running-stack
```

This mode checks PostgreSQL and Metabase health, verifies that Airflow reports no DAG import
errors, and confirms that all four expected DAGs are registered. It does not start or stop
services, run migrations, download feeds or modify rows. PostgreSQL contains Airflow and
Metabase metadata only. Verify the current S3 Gold product separately through Athena or the
Metabase dashboard.

## Scenario A — immutable and idempotent Raw storage

**Action:** store identical exact bytes twice, then store changed bytes.  
**Expected:** the retry resolves to the same path and creates no second artifact; changed
bytes create a different SHA-256/path. A simulated atomic-publish failure leaves neither a
partial JSON file nor a temporary file.

Evidence:

- `tests/unit/test_raw_storage.py`
- unique manifest key `(source, sha256)`

## Scenario B — invalid CISA snapshot

**Action:** watcher receives malformed content or a catalog with an empty array/count
mismatch.  
**Expected:** exact Raw bytes remain available, validation raises an error, normal ingestion
does not report success and current KEV state is unchanged. A retry with a valid new hash
reuses the already downloaded bytes and executes the normal transactional ingestion path.

Evidence:

- `test_new_invalid_snapshot_propagates_ingestion_failure_but_keeps_raw`
- `test_declared_catalog_count`
- `test_transaction_rollback`
- `test_daily_ingestion_writes_incremental_changes_atomically`

## Scenario C — incomplete EPSS archive and safe replay

**Action:** provide a structurally valid but implausibly small historical archive.  
**Expected:** completeness validation fails before opening the database. Previously committed
dates remain valid. Reprocessing a committed `(cve_id, score_date)` updates rather than
duplicates it, and an older backfill cannot regress `epss_current`.

Evidence:

- `test_incomplete_historical_archive_never_opens_database`
- `test_insert_repeat_update_dates_batch_and_retention`
- `test_current_does_not_regress_and_history_retention_is_inclusive`
- `test_rollback_across_batches`

## Scenario D — NVD pagination/outage recovery

**Action:** simulate a response whose `totalResults` changes after a page has already been
stored.  
**Expected:** ingestion fails after retaining Raw evidence and does not treat the incomplete
traversal as success. Durable coverage advances only after the whole window commits. On
recovery, modified backfill covers the missing interval. An older returned CVE cannot replace
a newer stored `last_modified` version.

Evidence:

- `test_total_change_fails_after_raw_storage`
- `test_pagination_and_duplicate_resolution`
- `test_older_record_cannot_replace_newer_record`
- orchestration/checkpoint regression tests in `tests/airflow/`

## Scenario E — analytical output and trust indicators

With the stack running, the demo verifies the local control-plane and Metabase services. Show the
current priority summary and trust indicators through the Metabase dashboard or read-only Athena
queries. The expected result is not a fixed row count because the public sources evolve. The
dashboard must identify its committed Gold snapshot and expose freshness or lineage metadata.

## Scenario F — local-to-S3 reconciliation recovery

**Action:** dry-run a valid local artifact and a same-size artifact with the wrong SHA-256;
then simulate an S3 failure after one prior location has been committed.
**Expected:** dry-run makes no AWS call and reports the corrupt copy; apply mode propagates the
S3 error while preserving the earlier location. A retry can reuse the already-created object,
records only the missing S3 location, and does not increment the logical artifact's
`seen_count`.

Evidence:

- `tests/unit/test_raw_storage_reconciliation.py`
- `test_raw_artifact_can_have_local_and_s3_locations`
- `test_reconciliation_excludes_invalid_cisa_git_snapshots`

## Scenario G — restore exact bytes from S3 Bronze

**Action:** select an artifact that has a verified `raw_artifact_locations` S3 row and run
`threatflow-restore-raw-artifact` with its source and SHA-256.
**Expected:** the recorded S3 object version is downloaded, its byte size and SHA-256 are
verified, and the exact bytes are atomically published to the configured local Raw directory.
With `--target-dir`, the drill does not change the manifest. Without it, the command refreshes
the local physical location without incrementing `seen_count`. Neither mode writes normalized
application tables. A corrupt download fails before any local write.

```bash
uv run threatflow-restore-raw-artifact \
  --source epss \
  --sha256 <64-character-sha256> \
  --target-dir /tmp/threatflow-bronze-restore-demo
```

Evidence:

- `tests/unit/test_raw_storage_restore.py`
- a successful non-invasive drill result with `manifest_updated=false`
- matching SHA-256 in the manifest, S3 URI and restored local filename

## Interpreting results

- `PASS`: command executed and its assertions passed.
- `FAIL`: command executed and found a defect; do not present the demo as successful.
- `NOT VERIFIED`: environmental prerequisite was unavailable, commonly Docker/Airflow.
- A skipped integration test is never evidence that PostgreSQL behavior passed.

