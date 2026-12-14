# ThreatFlow weekly status — Week 3 (final week)

**Status: Green — project completed and ready for final presentation**

The final week focused on stabilising the implemented pipeline, verifying that the documentation
matches the current architecture, and preparing a reproducible technical demonstration. ThreatFlow
now presents one consistent end-to-end story: source-specific ingestion, immutable S3 Bronze,
validated and partitioned Silver Parquet, Glue-built Gold products, Athena serving, Metabase
analytics, and CloudWatch/SNS observability.

## Completed this week

- Audited the active code, Airflow DAGs, Docker Compose, Terraform, tests and documentation, and
  removed outdated descriptions of the earlier PostgreSQL-centred MVP. PostgreSQL is now described
  correctly as metadata storage for Airflow and Metabase rather than the analytical data plane.
- Updated the capstone report, data model, data catalog, governance documentation, architecture
  decisions and presentation script to reflect the implemented S3 Bronze/Silver/Gold pipeline.
- Improved the reproducible capstone demo. The running-stack mode now verifies PostgreSQL and
  Metabase health, Airflow DAG parsing and all four expected DAG IDs without querying obsolete
  application tables or modifying pipeline data.
- Fixed local Spark verification by making the demo select JDK 21 explicitly and fail with an
  actionable message when the required runtime is unavailable.
- Finalised the technical presentation and demonstration materials covering the data sources,
  batch ETL decisions, source-aware partitioning, idempotency, data-quality gates, notifications,
  monitoring, Athena results and the Metabase investigation view.

## Final technical outcome

ThreatFlow ingests NVD, CISA KEV and FIRST EPSS according to their different source semantics.
Accepted exact bytes are stored immutably in S3 Bronze; invalid or implausibly incomplete payloads
are quarantined and fail closed. Source-specific SQS/Lambda transformations publish typed Silver
Parquet and manifests, while Glue Spark creates reconciled Gold detail and summary products.
Glue Catalog and Athena expose the analytical contract used by Metabase, and CloudWatch, DLQs and
SNS notifications make operational failures visible.

The design preserves the project priorities: data correctness, safe recovery, idempotency,
observability and reproducible execution. The pipeline intentionally remains batch-oriented and
avoids unnecessary always-on infrastructure.

## Verification evidence

The final current-state audit on 9 December 2026 recorded:

- **PASS:** Ruff static checks.
- **PASS:** full Python suite — 250 passed, 1 skipped.
- **PASS:** disposable PostgreSQL compatibility integration tests.
- **PASS:** base and AWS-overlay Docker Compose validation.
- **PASS:** running PostgreSQL and Metabase health checks.
- **PASS:** Airflow import-error check and registration of all four expected DAGs.
- **PASS:** Terraform formatting and validation for the development environment and 11 modules.
- **PASS:** Terraform mocked module tests — 21 runs, 0 failed.
- **PASS:** Alembic migration regression test without the previous path-separator warning.

The skipped Python test is the local Airflow `DagBag` contract because Airflow is installed in the
container rather than the project virtual environment. Container-level Airflow parsing was tested
separately and passed.

## Challenges and lessons learned

- Public feeds cannot share one generic incremental-loading strategy. NVD requires modification
  windows, CISA is a current-catalog snapshot, and EPSS history is keyed by source score date.
- Idempotency requires more than avoiding duplicate rows. Stable object identities, manifests,
  checkpoints, input fingerprints and commit-last publication are all part of safe replay.
- Documentation can become a technical risk when it describes an earlier architecture. The final
  audit was necessary to ensure that the presentation, runbooks and implementation tell the same
  story.
- A successful data pipeline also needs evidence of failure handling. Quarantine, DLQs, alarms,
  notifications and recovery procedures are part of the deliverable rather than optional extras.

## Remaining limitations and future scope

- ThreatFlow does not include organisational asset inventory, installed-product matching or
  business criticality, so it supports prioritisation but does not claim organisational exposure.
- Production adoption would require formal RPO/RTO targets, scheduled backup/restore drills and
  longer operational monitoring.
- Run-level metrics can be expanded to distinguish fetched, validated, written, unchanged and
  rejected records more consistently across all stages.
- Iceberg or another table format should be considered only if future update, delete or query
  requirements outgrow immutable Parquet partitions.

## Blockers / help needed

None. The capstone scope is complete.

## Questions for coaches

Feedback is welcome on the source-aware partitioning strategy, the balance between reliability and
capstone complexity, and the clarity of the final technical demonstration.

## Final milestone deliverables

- [README](../README.md)
- [Capstone report](capstone-report.md)
- [Current-state audit](current-state-audit-2026-12-09.md)
- [Failure and recovery demonstration](failure-recovery-demo.md)
- [Presentation script](presentation-script.md)
