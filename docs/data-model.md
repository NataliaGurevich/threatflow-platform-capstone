# ThreatFlow data model

## Model objective

The active model separates immutable source evidence, validated source history and analytical
products. Source-effective time remains distinct from acquisition and processing time.

```mermaid
flowchart LR
    subgraph Bronze["Bronze: immutable evidence"]
        NVD["NVD pages<br/>source + SHA-256"]
        NW["NVD window manifest<br/>mode + UTC boundaries"]
        CISA["CISA catalog snapshot<br/>source + SHA-256"]
        EPSS["EPSS daily archive<br/>source + SHA-256"]
        Q["Quarantine<br/>rejected exact bytes"]
        CP["S3 control state<br/>NVD covered_until"]
    end

    subgraph Silver["Silver: validated source history"]
        NS["NVD committed windows<br/>one CVE observation per window"]
        CS["CISA committed snapshots<br/>one CVE per revision"]
        ES["EPSS score partitions<br/>one CVE per score_date"]
    end

    subgraph Gold["Gold: analytical products"]
        GD["vulnerability_priority_daily<br/>one prioritised CVE per snapshot_date"]
        GS["vulnerability_priority_summary_daily<br/>one priority tier per snapshot_date"]
        PC["shared product commit<br/>input fingerprint + run_id"]
    end

    NVD --> NW --> NS
    CISA --> CS
    EPSS --> ES
    NS --> GD
    CS --> GD
    ES --> GD
    GD --> GS
    GD --> PC
    GS --> PC
```

PostgreSQL is not an application-data layer in the active runtime. Docker Compose creates
separate logical databases for Airflow and Metabase metadata. The repository retains SQLAlchemy
models, Alembic migrations and repository tests for legacy compatibility, historical migration
and recovery tooling.

## Layer roles and grains

| Layer | Dataset or state | Grain / identity | Main guarantee |
| --- | --- | --- | --- |
| Bronze | NVD source pages | One exact page per source SHA-256 | Original response bytes and pagination evidence are immutable |
| Bronze | NVD window manifest | One request mode and UTC window | Published only after complete pagination |
| Bronze | CISA catalog | One exact complete snapshot per SHA-256 | Empty, count-mismatched or implausibly small catalogs are quarantined |
| Bronze | EPSS archive | One exact compressed file per source date and SHA-256 | Source date and completeness checks pass before acceptance |
| Control | NVD checkpoint | One S3 control object | `covered_until` advances conditionally after a complete accepted chunk |
| Silver | NVD windows | CVE observations inside one committed request window | Latest `lastModified` wins during Gold resolution; equal-version conflicts fail |
| Silver | CISA snapshots | One CVE inside one committed revision | Snapshot identity and effective time remain explicit |
| Silver | EPSS scores | One CVE per `score_date` | Unique CVE/date, typed ranges and exact source date |
| Gold | `vulnerability_priority_daily` | One prioritised CVE per `snapshot_date` and immutable `run_id` | Explainable tier plus source lineage |
| Gold | `vulnerability_priority_summary_daily` | One tier per `snapshot_date` and `run_id` | Reconciles exactly with Gold detail |
| Serving | Glue Catalog and Athena views | Exact committed S3 partitions | Readers never depend on an uncommitted broad prefix |

## Bronze object identities

Accepted source bytes use content-addressed S3 keys such as:

```text
s3://<bronze-bucket>/bronze/source=nvd/sha256=<sha256>.json
s3://<bronze-bucket>/bronze/source=cisa_kev/sha256=<sha256>.json
s3://<bronze-bucket>/bronze/source=epss/sha256=<sha256>.csv.gz
```

Rejected bytes use the isolated quarantine prefix and do not produce a successful source commit:

```text
s3://<bronze-bucket>/bronze/_quarantine/source=<source>/sha256=<sha256>.<extension>
```

## Silver source semantics

- **NVD:** publication time and modification time are different. Daily ingestion follows
  `lastModified`; historical `published` and recovery `modified` modes remain separate. Gold
  resolves multiple committed observations using source `lastModified` ordering.
- **CISA KEV:** one feed is a complete current catalog, not a historical-date API. A requested
  backfill range performs one current `snapshot_sync`; historical revisions require actual
  accepted revision evidence.
- **EPSS:** `score_date` is part of the business key. Acquisition time never substitutes for the
  score date, and historical retrieval targets the requested archive date.

Each Silver partition contains typed compressed Parquet and a manifest describing the exact
Bronze input, schema/transform version, record count, output checksum and effective time. Writers
publish data first and the manifest last. Identical retries verify and reuse committed output;
conflicting content for the same immutable identity fails.

## Gold analytical model

The Gold detail product combines committed Silver inputs by CVE ID and produces the reviewable
tiers `P1`, `P2`, `P3` and `WATCH`. Left joins preserve a confirmed KEV entry even when NVD or EPSS
enrichment is temporarily absent.

The Gold summary contains one row for every tier, including zero-count tiers. Before publication,
quality gates verify schema, allowed tiers, unique business keys, EPSS ranges and exact
detail/summary reconciliation.

`run_id` derives from the canonical input fingerprint. The shared product commit is written after
both detail and summary succeed. Glue Catalog registers only the exact committed run locations,
and Athena views form the serving contract for Metabase.

Important lineage fields include:

- `snapshot_date` and immutable `run_id`;
- `policy_version` and `input_fingerprint`;
- source-effective timestamps and selected Silver manifest identities;
- reconstruction indicators such as `nvd_history_complete`.

## Invariants

1. Exact source bytes are retained before analytical transformation.
2. Syntactically valid but implausibly incomplete payloads do not become successful inputs.
3. Retries reuse stable content and partition identities instead of creating duplicates.
4. NVD coverage advances only after complete pagination and accepted Bronze publication.
5. Silver manifests and the Gold product commit are published last.
6. Gold detail and summary reconcile before Catalog registration.
7. Missing cross-source enrichment does not hide a confirmed CISA KEV entry.
8. No dataset claims organisation-specific exposure without asset inventory and product matching.

## Legacy PostgreSQL boundary

`migrations/`, `src/threatflow/models/` and `src/threatflow/repository/` describe the earlier local
application model and remain covered by disposable PostgreSQL integration tests. Bootstrap,
restore and reconciliation utilities may read that historical manifest state. New daily
ingestion, Silver publication and Gold serving must not depend on those business tables.
