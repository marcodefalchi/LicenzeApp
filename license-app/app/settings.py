from pathlib import Path
import os
from typing import Optional
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# directory dove si trova questo file (…/app)
BASE_DIR = Path(__file__).resolve().parent

def _env_file() -> str:
    env = os.getenv("APP_ENV", "").strip().lower()
    name = f".env.{env}" if env else ".env"
    return str(BASE_DIR / name)

class Settings(BaseSettings):
    app_env: str = Field(default="dev", alias="APP_ENV")

    # DSN completo (prioritario)
    database_url: Optional[str] = Field(default=None, alias="DATABASE_URL")

    # Oppure i pezzi (fallback)
    db_host: Optional[str] = Field(default=None, alias="DB_HOST")
    db_port: int = Field(default=5432, alias="DB_PORT")
    db_user: Optional[str] = Field(default=None, alias="DB_USER")
    db_password: Optional[str] = Field(default=None, alias="DB_PASSWORD")
    db_name: Optional[str] = Field(default=None, alias="DB_NAME")

    model_config = SettingsConfigDict(
        env_file=_env_file(),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def SQLALCHEMY_DATABASE_URI(self) -> str:
        if self.database_url:
            return self.database_url
        if self.db_host and self.db_user and self.db_name:
            driver = "postgresql+psycopg2"
            pwd = f":{self.db_password}" if self.db_password else ""
            return f"{driver}://{self.db_user}{pwd}@{self.db_host}:{self.db_port}/{self.db_name}"
        raise ValueError("Database config missing: set DATABASE_URL or DB_* vars.")

settings = Settings()
