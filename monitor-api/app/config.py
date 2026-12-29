from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = (
        "postgresql+psycopg://asm_user:change_me_in_local_env@postgres:5432/attack_surface_monitor"
    )
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    cors_origins: str = "http://localhost:5173"

    # Scanner & scheduler settings
    scan_targets: str = "lab-web,lab-ssh"
    scan_interval_minutes: int = 60
    enable_scheduler: bool = True
    nmap_timeout_seconds: int = 120
    tls_expiry_warning_days: int = 14

    # Alerting channels (optional; dry-run stdout logging when unset)
    discord_webhook_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    alert_cooldown_seconds: int = 3600

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
