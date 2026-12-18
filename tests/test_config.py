from pydantic import SecretStr

from app.config import Settings


def test_settings_load_from_environment(monkeypatch):
    # Pretend these environment variables exist on the machine.
    monkeypatch.setenv("GITHUB_APP_ID", "123456")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "super-secret-webhook")
    monkeypatch.setenv(
        "GITHUB_PRIVATE_KEY_BASE64",
        "super-secret-private-key",
    )
    monkeypatch.setenv("SMEE_URL", "https://smee.io/example")
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://user:password@localhost/testdb",
    )

    # Load the settings just like the real application would.
    settings = Settings()

    # Normal values should load correctly.
    assert settings.github_app_id == "123456"
    assert settings.smee_url == "https://smee.io/example"
    assert settings.database_url == "postgresql://user:password@localhost/testdb"

    # Secret values should also load correctly.
    assert settings.github_webhook_secret.get_secret_value() == "super-secret-webhook"
    assert settings.github_private_key_base64.get_secret_value() == "super-secret-private-key"

    # The secrets should be SecretStr objects.
    assert isinstance(settings.github_webhook_secret, SecretStr)
    assert isinstance(settings.github_private_key_base64, SecretStr)

    # Their actual values should NOT appear when Settings is represented/printed.
    settings_repr = repr(settings)

    assert "super-secret-webhook" not in settings_repr
    assert "super-secret-private-key" not in settings_repr
    assert "**********" in settings_repr


def test_llm_settings_defaults_and_secret(monkeypatch):
    monkeypatch.setenv("GITHUB_APP_ID", "1")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "a-long-enough-secret")
    monkeypatch.setenv("GITHUB_PRIVATE_KEY_BASE64", "k")
    monkeypatch.setenv("DATABASE_URL", "sqlite://")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-very-secret")
    monkeypatch.setenv("MODEL_REVIEW", "some-model")

    settings = Settings()

    assert settings.model_review == "some-model"
    assert settings.max_files_per_pr == 30
    assert settings.max_chars_per_file == 20000
    assert settings.model_timeout_seconds == 60.0
    assert settings.anthropic_api_key.get_secret_value() == "sk-ant-very-secret"
    assert "sk-ant-very-secret" not in repr(settings)


# --- startup checks (audit, Branch 6) -------------------------------------------------------------

import pytest  # noqa: E402
from pydantic import ValidationError  # noqa: E402


def _base(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in {
        "GITHUB_APP_ID": "1",
        "GITHUB_WEBHOOK_SECRET": "a-long-enough-secret",
        "GITHUB_PRIVATE_KEY_BASE64": "k",
        "DATABASE_URL": "sqlite://",
        "ANTHROPIC_API_KEY": "sk-ant-x",
        "MODEL_REVIEW": "some-model",
    }.items():
        monkeypatch.setenv(key, value)


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"JOB_DEADLINE_SECONDS": "700"}, "JOB_DEADLINE_SECONDS"),  # past the 600 s lease
        ({"MODEL_REVIEW": ""}, "model_review"),
        ({"MODEL_TRIAGE": " "}, "MODEL_TRIAGE"),
        ({"GITHUB_WEBHOOK_SECRET": "short"}, "GITHUB_WEBHOOK_SECRET"),
        ({"MAX_FILES_PER_PR": "0"}, "max_files_per_pr"),
        ({"RETENTION_JOBS_DAYS": "-1"}, "retention_jobs_days"),
        ({"JOB_MAX_ATTEMPTS": "0"}, "job_max_attempts"),
        # Architecture after the investigator: one more model call with its retries.
        ({"AGENT_ENABLED": "true", "ARCHITECTURE_AGENT_ENABLED": "true"}, "ARCHITECTURE"),
    ],
)
def test_settings_refuse_values_that_break_at_runtime(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], message: str
) -> None:
    _base(monkeypatch)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(ValidationError, match=message):
        Settings(_env_file=None)  # type: ignore[call-arg]


def test_empty_optional_secrets_mean_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    """`LANGSMITH_API_KEY=` in .env is "no key", not an empty key sent to LangSmith."""
    _base(monkeypatch)
    monkeypatch.setenv("LANGSMITH_API_KEY", "")
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "")
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.langsmith_api_key is None and settings.alert_webhook_url is None
