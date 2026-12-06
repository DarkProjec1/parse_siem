"""Application settings (loaded from env / .env)."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Redis
    redis_host: str = Field(default="localhost", alias="REDIS_HOST")
    redis_port: int = Field(default=6379, alias="REDIS_PORT")
    redis_db: int = Field(default=0, alias="REDIS_DB")
    redis_password: str | None = Field(default=None, alias="REDIS_PASSWORD")
    redis_retry_base_delay: float = Field(default=1.0, alias="REDIS_RETRY_BASE_DELAY")
    redis_retry_max_delay: float = Field(default=30.0, alias="REDIS_RETRY_MAX_DELAY")

    # PostgreSQL
    postgres_host: str = Field(default="localhost", alias="POSTGRES_HOST")
    postgres_port: int = Field(default=5432, alias="POSTGRES_PORT")
    postgres_user: str = Field(default="mac_user", alias="POSTGRES_USER")
    postgres_password: str = Field(default="mac_password", alias="POSTGRES_PASSWORD")
    postgres_db: str = Field(default="security_events", alias="POSTGRES_DB")

    # Queues
    queue_raw: str = Field(default="raw_data_queue", alias="QUEUE_RAW")
    queue_normalized: str = Field(default="normalized_queue", alias="QUEUE_NORMALIZED")
    queue_enriched: str = Field(default="enriched_queue", alias="QUEUE_ENRICHED")
    queue_error: str = Field(default="error_queue", alias="QUEUE_ERROR")

    # Paths
    logs_dir: str = Field(default="./data/logs", alias="LOGS_DIR")
    csv_dir: str = Field(default="./data/csv", alias="CSV_DIR")
    archive_dir: str = Field(default="./data/archive", alias="ARCHIVE_DIR")
    errors_dir: str = Field(default="./data/errors", alias="ERRORS_DIR")
    buffer_dir: str = Field(default="./data/buffer", alias="BUFFER_DIR")
    datasets_dir: str = Field(default="./data/datasets", alias="DATASETS_DIR")
    dataset_max_rows: int = Field(default=8000, alias="DATASET_MAX_ROWS")
    geoip_db_path: str = Field(
        default="./data/geoip/GeoLite2-City.mmdb", alias="GEOIP_DB_PATH"
    )

    # Threat Intel keys
    otx_api_key: str | None = Field(default=None, alias="OTX_API_KEY")
    virustotal_api_key: str | None = Field(default=None, alias="VIRUSTOTAL_API_KEY")
    abuseipdb_api_key: str | None = Field(default=None, alias="ABUSEIPDB_API_KEY")
    ti_cache_key: str = Field(default="ti_cache", alias="TI_CACHE_KEY")
    ti_cache_ttl_hours: int = Field(default=168, alias="TI_CACHE_TTL_HOURS")
    ti_local_cache: str = Field(
        default="./data/cache/ti_reputation.json", alias="TI_LOCAL_CACHE"
    )
    ti_otx_max_pages: int = Field(default=3, alias="TI_OTX_MAX_PAGES")
    abuseipdb_confidence_min: int = Field(default=90, alias="ABUSEIPDB_CONFIDENCE_MIN")
    abuseipdb_limit: int = Field(default=500, alias="ABUSEIPDB_LIMIT")

    # Runtime
    batch_size: int = Field(default=1000, alias="BATCH_SIZE")
    poll_interval: float = Field(default=1.0, alias="POLL_INTERVAL")
    max_retries: int = Field(default=5, alias="MAX_RETRIES")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    netflow_port: int = Field(default=2055, alias="NETFLOW_PORT")
    csv_chunk_rows: int = Field(default=200, alias="CSV_CHUNK_ROWS")
    collector_mode: str = Field(default="log", alias="COLLECTOR_MODE")
    collector_id: str = Field(default="collector-1", alias="COLLECTOR_ID")

    @property
    def redis_url(self) -> str:
        if self.redis_password:
            return (
                f"redis://:{self.redis_password}@"
                f"{self.redis_host}:{self.redis_port}/{self.redis_db}"
            )
        return f"redis://{self.redis_host}:{self.redis_port}/{self.redis_db}"

    @property
    def postgres_dsn(self) -> str:
        return (
            f"postgresql+psycopg2://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        extra = "ignore"


@lru_cache
def get_settings() -> Settings:
    return Settings()
