# ThreatFlow weekly status — Week 2

**Status: Green (self-rated)**

The Week 2 milestone focused on operational reliability and data quality. ThreatFlow now uses the
AWS-backed data plane, applies explicit data-quality logging and fail-closed validation, and sends
notifications for terminal failures across the Bronze, Silver, and Gold stages.

**Done last week:**

- Refactored ingestion to use the AWS-backed data plane and improved Airflow recovery after
  service failures.
- Implemented data-quality logging with three levels: `INFO` for successful processing,
  `WARNING` for accepted schema drift, and `ERROR` for rejected data.
- Added fail-closed validation, Bronze quarantine handling, and one Airflow notification after a
  task reaches its final failed state.
- Added CloudWatch and SNS notifications for Silver processing failures, stalled queues,
  non-empty DLQs, and terminal Gold Glue failures.
- Expanded unit and Airflow regression tests for validation, notifications, retries, and failure
  handling.

**This week's goals (max 3):**

1. **CI/CD:** add GitHub Actions for linting, tests, Docker Compose validation, and Terraform
   validation.
2. **Testing:** expand integration coverage for Airflow, PostgreSQL, and AWS-backed pipeline
   components.
3. **Observability and demo:** refine dashboards, document the notification and recovery flow,
   and prepare the final data-quality presentation and end-to-end demonstration.

**Blockers / help needed:**

—

**Questions for coaches:**

—

**This week's milestone deliverable:**
[README](https://github.com/NataliaGurevich/threatflow-platform-capstone/blob/main/README.md)
