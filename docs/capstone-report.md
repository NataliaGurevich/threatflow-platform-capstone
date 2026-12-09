# ThreatFlow capstone report

## Executive summary

ThreatFlow is an end-to-end cybersecurity data pipeline that acquires NVD, CISA KEV and
FIRST EPSS public data, preserves exact source bytes, validates source-specific integrity,
publishes typed source history, and builds explainable vulnerability investigation outputs.

The intended user is a vulnerability-management, SOC or threat-intelligence analyst. The
primary product is a priority queue answering:

> Which CVEs should be investigated first, if the affected products are present in the
> organisation?

ThreatFlow combines three different signals:

- NVD CVSS and CWE describe technical severity and weakness context;
- CISA KEV identifies confirmed exploitation and remediation context;
- EPSS estimates exploitation probability and provides a daily trend.

It does not contain asset inventory, installed versions, exposure, business criticality or
remediation status. It therefore supports investigation and triage but does not claim that a
specific organisation is vulnerable.

## Capstone evidence map

| Requirement | ThreatFlow evidence |
| --- | --- |
| Problem and end user | This report and `docs/vulnerability-prioritization.en.md` |
| Candidate data assessment | `docs/dataset-assessment.md` |
| Data catalog | `docs/data-catalog.md` |
| Architecture and trade-offs | `docs/data-pipeline-treatflow.md` |
| Data model and grain | `docs/data-model.md`, Parquet schemas and commit manifests |
| Reproducible ingestion | Source-specific services under `src/threatflow/ingestion/` and Airflow DAGs |
| Raw/replay storage | `raw_storage.py`, S3 Bronze identities, quarantine and NVD window manifests |
| Incremental processing | S3 NVD checkpoint, CISA snapshot identities and EPSS source dates |
| Data quality | Bronze/Silver/Gold validation, manifests and reconciliation tests |
| Error/recovery demonstration | `docs/failure-recovery-demo.md`, unit/integration tests and backfill CLI |
| Logging/observability | Stage logs, Airflow state, CloudWatch alarms, queues and DLQs |
| Governance/security | `docs/governance.md`, `.env.example`, IAM and separated metadata roles |
| Data product | Gold detail/summary Parquet, Athena views and Metabase dashboards |
| Reproduction | `README.md`, `scripts/run-capstone-demo.sh` and Airflow/CLI scripts |

## Data selection

NVD is the hero dataset, CISA KEV is the fallback dataset and EPSS is the time-series
enrichment. The complete comparison, source constraints and limitations are documented in
[dataset-assessment.md](dataset-assessment.md).

Using the three together is not unnecessary complexity: they answer different parts of the
same user decision. A high CVSS score does not mean likely exploitation, EPSS does not
measure impact, and KEV does not describe organisational exposure.

## Implemented architecture

```mermaid
flowchart LR
    NVD[NVD API] --> AF[Airflow schedules and backfill]
    CISA[CISA KEV] --> AF
    EPSS[FIRST EPSS archives] --> AF
    AF --> APP[Python ingestion and validation]
    APP --> B[S3 Bronze exact bytes]
    APP --> Q[S3 quarantine]
    B --> SQS[SQS source queues]
    SQS --> L[Source Lambda transforms]
    L --> S[S3 Silver Parquet and manifests]
    S --> G[Glue Spark Gold]
    G --> GP[S3 Gold detail and summary]
    G --> CAT[Glue Catalog partitions]
    GP --> ATH[Athena views]
    CAT --> ATH
    ATH --> MB[Metabase dashboards]
    AF -. failures .-> CW[CloudWatch and SNS]
    SQS -. lag and DLQ .-> CW
    G -. terminal state .-> CW
```

Airflow is orchestration only. HTTP, pagination, validation and transformation belong to
ingestion and transformation modules. Exact source bytes are stored in S3 Bronze before analytical
transformation. Source-specific SQS/Lambda paths publish committed Silver Parquet, and Glue Spark
publishes reconciled Gold detail and summary datasets. PostgreSQL stores Airflow and Metabase
metadata only. Retained SQLAlchemy repositories and migrations support compatibility, recovery
utilities and isolated regression tests, not the active daily data path.

## Incremental and recovery strategy

- **NVD:** deterministic UTC modification windows and a durable S3 `covered_until` checkpoint.
  Failed/incomplete pagination cannot advance coverage. Historical `published` and recovery
  `modified` backfills remain distinct.
- **CISA:** each fetch is a complete current snapshot. Exact-content SHA-256 identifies revisions;
  unchanged content is idempotent. Historical reconstruction uses accepted revision evidence and
  never manufactures past snapshots from today's feed.
- **EPSS:** source score date is the business date. `(cve_id, score_date)` is the Silver business
  key, and committed date partitions make exact-date retries idempotent.

## Data quality and failure safety

ThreatFlow validates identifiers, types, required fields, dates, score ranges, duplicates,
declared counts, plausible completeness, pagination consistency and stale versions. Invalid
or incomplete input fails the task instead of publishing success. Rejected bytes remain in
quarantine, immutable committed inputs remain replayable, and manifests/product commits are
published last so downstream readers do not observe partial output.

The reproducible scenarios and commands are in
[failure-recovery-demo.md](failure-recovery-demo.md).

## Data product

The Gold detail product applies explicit, reviewable policy tiers:

- `P1`: confirmed KEV plus high EPSS or known ransomware context;
- `P2`: other confirmed KEV entries;
- `P3`: high/critical CVSS plus high EPSS outside KEV;
- `WATCH`: high/critical CVSS with a material seven-day EPSS increase.

The Gold summary supports current KPIs and trends. Athena views provide current priority, KEV
exposure, EPSS distribution, vendor exposure and CVE drill-through for Metabase. The thresholds
are a documented project policy rather than an official universal risk standard.

## Governance

The current sources contain public vulnerability intelligence rather than personal or
organisation-specific asset data. Credentials are external configuration, source ownership
and attribution are recorded, and operational/database principals are separated. Full
licensing, retention, privacy and responsible-interpretation decisions are in
[governance.md](governance.md).

## Reproduce and demonstrate

```bash
cp .env.example .env
uv sync --group dev
./scripts/run-capstone-demo.sh
```

For the complete local platform, set non-placeholder secrets in `.env`, then use the Docker
Compose instructions in the root README. To verify the running local control plane and BI
service, run:

```bash
./scripts/run-capstone-demo.sh --with-running-stack
```

The demo never calls production APIs or performs a backfill. PostgreSQL integration tests use
disposable containers. The running-stack mode checks service health, DAG parsing and the four
expected DAG IDs. PostgreSQL stores service metadata only; verify the S3 Gold analytical product
separately through Athena or Metabase.

## Limitations and future improvements

- Add asset inventory and product matching before making organisation-specific claims.
- S3 Bronze replication, historical reconciliation and an exact-byte restore drill are now
  verified in the development account; retain the dated evidence and resolve the documented
  pre-fix invalid-object cleanup before treating the layer as fully complete.
- Evaluate Iceberg only if update/delete/query requirements outgrow immutable Parquet partitions.
- Add a CI environment with Docker for container-level Airflow parsing and isolated integration
  tests; the existing CI validates code, Compose and Terraform without applying AWS resources.
- Perform and record a measured backup/restore drill and final RPO/RTO.
- Improve run-level fetched/validated/written/unchanged/rejected metrics.

The project intentionally avoids Kafka, Kubernetes and continuously running distributed
infrastructure. Glue Spark is the implemented bounded daily Gold engine.

