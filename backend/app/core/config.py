from functools import lru_cache

from typing import Annotated

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "VeriMail"
    app_env: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    secret_key: SecretStr
    database_url: str
    google_client_id: str | None = None
    google_client_secret: SecretStr | None = None
    google_redirect_uri: str | None = None
    gmail_token_encryption_key: SecretStr | None = None
    ml_model_path: str = "models/verimail.joblib"
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"
    cors_origins: Annotated[list[str], NoDecode] = Field(default_factory=lambda: ["http://localhost:3000", "http://localhost:5173"])
    log_level: str = "INFO"
    security_dns_timeout: float = 5.0
    security_rdap_timeout: float = 5.0
    security_rdap_base_url: str = "https://rdap.org/domain"
    security_new_domain_days: int = 90
    security_very_new_domain_days: int = 30
    attachment_max_size_bytes: int = 10 * 1024 * 1024
    attachment_max_pdf_pages: int = 25
    attachment_max_extracted_chars: int = 100_000
    attachment_max_zip_uncompressed_bytes: int = 25 * 1024 * 1024
    attachment_max_zip_entries: int = 500
    attachment_max_image_pixels: int = 25_000_000
    attachment_tesseract_cmd: str | None = None
    url_reputation_enabled: bool = False
    url_reputation_timeout: float = 4.0
    virustotal_api_key: SecretStr | None = None
    google_safe_browsing_api_key: SecretStr | None = None
    report_rate_limit_per_hour: int = 20
    admin_api_key: SecretStr | None = None
    risk_low_max: int = 29
    risk_suspicious_max: int = 59
    scan_max_email_bytes: int = 2 * 1024 * 1024
    scan_cache_ttl_seconds: int = 3600
    celery_task_soft_time_limit: int = 30
    celery_task_time_limit: int = 45
    celery_task_max_retries: int = 3

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
