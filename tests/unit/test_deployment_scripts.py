import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    "script",
    [
        Path("scripts/rebuild-airflow.sh"),
        Path("scripts/release-aws-lambdas.sh"),
    ],
)
def test_deployment_script_has_valid_bash_syntax_and_help(script: Path) -> None:
    assert script.stat().st_mode & 0o111
    subprocess.run(["bash", "-n", str(script)], check=True)
    result = subprocess.run(
        ["bash", str(script), "--help"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Usage:" in result.stdout


def test_lambda_release_requires_explicit_saved_plan_apply() -> None:
    source = Path("scripts/release-aws-lambdas.sh").read_text()
    assert "terraform -chdir=\"$environment_dir\" plan -out=\"$plan_name\"" in source
    assert "terraform -chdir=\"$environment_dir\" apply \"$plan_name\"" in source
    assert "-auto-approve" not in source
    assert "terraform_plan_sha256" in source
    assert 'select(.change.actions | index("delete"))' in source
    assert 'build_and_push nvd "$nvd_repository"' in source
    assert "nvd_silver_lambda_image_uri" in source
    assert 'for function_name in "$cisa_function" "$epss_function" "$nvd_function"' in source


def test_capstone_demo_matches_current_metadata_only_postgres_architecture() -> None:
    script = Path("scripts/run-capstone-demo.sh")
    source = script.read_text()

    subprocess.run(["bash", "-n", str(script)], check=True)
    assert "check_expected_airflow_dags" in source
    assert "nvd_daily cisa_daily epss_daily threat_intel_backfill" in source
    assert "check_metabase_health" in source
    assert "http://localhost:3000/api/health" in source
    assert "configure_java_21" in source
    assert "JDK 21 for local Spark tests" in source
    assert "analytics/local/vulnerability_priority_summary.sql" not in source
    assert "analytics/local/data_quality_overall_status.sql" not in source
    assert "PostgreSQL stores Airflow and Metabase metadata only" in source


@pytest.mark.parametrize(
    "generated_path",
    [
        "infra/environments/dev/image-overrides.auto.tfvars.json",
        "infra/environments/dev/release-manifest.json",
        "infra/environments/dev/tfplan",
    ],
)
def test_generated_release_files_are_ignored(generated_path: str) -> None:
    result = subprocess.run(
        ["git", "check-ignore", generated_path],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
