#!/usr/bin/env bash
set -u

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"

with_running_stack=false
if [[ "${1:-}" == "--with-running-stack" ]]; then
  with_running_stack=true
elif [[ $# -gt 0 ]]; then
  echo "Usage: $0 [--with-running-stack]" >&2
  exit 2
fi

failures=0

run_required() {
  local label="$1"
  shift
  echo
  echo "==> $label"
  if "$@"; then
    echo "PASS: $label"
  else
    echo "FAIL: $label" >&2
    failures=$((failures + 1))
  fi
}

check_airflow_imports() {
  local output
  output="$(docker compose exec -T airflow-api-server airflow dags list-import-errors --output json)" || return 1
  [[ "$output" == "[]" ]]
}

check_expected_airflow_dags() {
  local output
  local dag_id
  output="$(docker compose exec -T airflow-api-server airflow dags list --output json)" || return 1
  for dag_id in nvd_daily cisa_daily epss_daily threat_intel_backfill; do
    grep -Eq "\"dag_id\"[[:space:]]*:[[:space:]]*\"${dag_id}\"" <<<"$output" || return 1
  done
}

check_metabase_health() {
  docker compose exec -T metabase \
    curl --fail --silent http://localhost:3000/api/health >/dev/null
}

configure_java_21() {
  local java_version
  local java_home_21

  java_version="$(java -version 2>&1 | head -n 1)" || true
  if [[ "$java_version" == *'"21.'* ]]; then
    return 0
  fi

  if [[ -x /usr/libexec/java_home ]] && \
    java_home_21="$(/usr/libexec/java_home -v 21 2>/dev/null)"; then
    export JAVA_HOME="$java_home_21"
    export PATH="$JAVA_HOME/bin:$PATH"
    echo "INFO: Using JDK 21 for local Spark tests: $JAVA_HOME"
    return 0
  fi

  echo "JDK 21 is required for the local Spark/Parquet tests." >&2
  echo "Configure JAVA_HOME to a JDK 21 installation and rerun the demo." >&2
  return 1
}

run_required "Ruff" .venv/bin/python -m ruff check .
run_required "JDK 21 for local Spark tests" configure_java_21
run_required "Unit and orchestration tests" .venv/bin/python -m pytest -q tests/unit tests/airflow/test_backfill_controller.py tests/airflow/test_orchestration.py
run_required "Compose configuration" docker compose config -q

echo
echo "==> Disposable PostgreSQL integration tests"
integration_output="$(mktemp)"
if .venv/bin/python -m pytest -q -rs tests/integration >"$integration_output" 2>&1; then
  cat "$integration_output"
  if grep -q "SKIPPED" "$integration_output"; then
    echo "NOT VERIFIED: PostgreSQL integration tests were skipped"
  else
    echo "PASS: Disposable PostgreSQL integration tests"
  fi
else
  cat "$integration_output" >&2
  echo "FAIL: Disposable PostgreSQL integration tests" >&2
  failures=$((failures + 1))
fi
rm -f "$integration_output"

if [[ "$with_running_stack" == true ]]; then
  run_required "Running PostgreSQL service" docker compose exec -T postgres pg_isready
  run_required "Airflow DAG import errors" check_airflow_imports
  run_required "Expected Airflow DAGs" check_expected_airflow_dags
  run_required "Running Metabase service" check_metabase_health

  echo
  echo "INFO: PostgreSQL stores Airflow and Metabase metadata only."
  echo "INFO: Verify the S3 Gold product through Athena or the Metabase dashboard separately."
fi

echo
if [[ "$failures" -eq 0 ]]; then
  echo "Capstone demo completed without failures. Review any NOT VERIFIED lines above."
  exit 0
fi

echo "Capstone demo completed with $failures failed step(s)." >&2
exit 1

