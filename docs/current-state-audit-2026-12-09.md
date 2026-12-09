# ThreatFlow current-state audit — 2026-12-09

## Scope

This audit compared the active code, DAGs, Docker Compose, Terraform, tests and primary project
documentation. It did not trigger public-source ingestion, run a backfill, apply Terraform or
modify AWS/data resources.

## Current runtime contract

- Local Airflow 3.1 is the orchestration control plane.
- NVD, CISA KEV and EPSS ingestion validates source semantics and writes accepted exact bytes to
  S3 Bronze; rejected bytes use the quarantine prefix.
- Source-specific SQS/Lambda paths publish committed Silver Parquet and manifests.
- Glue Spark resolves committed Silver inputs and publishes reconciled Gold detail and summary.
- Glue Catalog and Athena provide the serving contract used by Metabase.
- Local PostgreSQL stores Airflow and Metabase metadata only.
- SQLAlchemy application tables and migrations remain compatibility, migration and regression
  test assets rather than the active daily data path.

## Findings and corrections

### Medium — active documentation described the superseded PostgreSQL MVP

**Proof:** the previous capstone report, data model, data catalog, governance and presentation
script described local Raw bytes, PostgreSQL current/history serving and AWS as a future path,
while ADR 0003 and the ingestion code require S3 Bronze and the repository implements
Silver/Gold/Athena.

**Impact:** a reviewer or operator could run obsolete PostgreSQL analytical checks, describe the
wrong recovery boundary or misrepresent the implemented technology choices.

**Correction:** the active documents now describe the S3-only data plane, immutable Silver/Gold
commit contracts, metadata-only PostgreSQL role and implemented Glue Spark engine. Older defense
and architecture-study documents carry explicit historical-status notices. ADR 0004 now records
the implemented repository state without claiming the state of a particular AWS account.

**Regression:** `scripts/run-capstone-demo.sh --with-running-stack` no longer queries legacy
application tables. Its regression test asserts the metadata-only PostgreSQL boundary.

### Low — local Java selection could invalidate Spark demo tests

**Proof:** JDK 24 caused four local Parquet publication tests to fail with `getSubject is not
supported`; the same tests passed under JDK 21.

**Correction:** the demo checks for JDK 21 and selects an installed macOS JDK 21 automatically.
Other environments receive an actionable failure before the Spark tests.

## Verification

| Check | Result |
| --- | --- |
| Full Python test suite with JDK 21 | PASS — 250 passed, 1 skipped |
| Disposable PostgreSQL compatibility integration tests | PASS — included in the full suite |
| Ruff | PASS |
| `uv lock --check` | PASS — 45 packages resolved |
| Base Docker Compose configuration | PASS |
| AWS overlay Docker Compose configuration | PASS |
| Running PostgreSQL health | PASS |
| Airflow container import errors | PASS — empty |
| Four expected Airflow DAG IDs | PASS |
| Running Metabase health | PASS |
| Terraform formatting | PASS |
| Terraform validation | PASS — development environment and 11 modules |
| Terraform mocked module tests | PASS — 21 runs, 0 failed |
| Alembic raw-artifact migration test after config update | PASS — 1 passed, no warning |

The one skipped Python test is the local Airflow `DagBag` contract because Airflow is supplied by
the container rather than the project venv. The running Airflow container independently passed
the import-error and expected-DAG checks.

The audit initially reproduced three Alembic deprecation warnings from legacy
`prepend_sys_path` parsing. `alembic.ini` now declares `path_separator=os`; the migration test was
rerun without those warnings.

## Not verified

- No real public NVD, CISA or EPSS request was sent during this audit.
- No ingestion task or backfill was started.
- No Terraform plan/apply or AWS mutation was performed.
- The current contents and freshness of a specific AWS account's Bronze/Silver/Gold objects,
  Glue runs, Athena views and CloudWatch alarms were not re-queried.
- No destructive recovery drill was performed.

## Remaining operational actions

1. Before a final defense, show one already committed Gold snapshot in Athena or Metabase together
   with its `run_id`, `input_fingerprint`, source timestamps and quality metadata.
2. Keep the completed safe demo output as a fallback; do not depend on public APIs during the
   presentation.
3. Treat the long-form project-defense documents as historical rollout material unless their
   architecture sections are fully rewritten from the current capstone report.
