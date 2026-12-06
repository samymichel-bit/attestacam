"""Configuration centralisée pour AttestaCam."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ATT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AttestaCam"
    env: str = "local"
    demo_mode: bool = True
    db_path: str = "./data/attestacam.db"
    cors_origins: str = "http://localhost:8011,http://127.0.0.1:8011"
    api_keys_json: str = Field(default="")

    @property
    def db_file(self) -> Path:
        return Path(self.db_path)

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def parsed_api_keys(self) -> dict[str, dict[str, str]]:
        if self.api_keys_json.strip():
            raw = json.loads(self.api_keys_json)
            if not isinstance(raw, dict):
                raise ValueError("ATT_API_KEYS_JSON doit être un objet JSON.")
            return raw
        if self.demo_mode:
            return {
                "demo-scolarite-key": {
                    "actor_id": "scol-isp-yde",
                    "role": "scolarite",
                    "issuer_id": "isp-yde-demo",
                },
                "demo-directeur-key": {
                    "actor_id": "dir-isp-yde",
                    "role": "directeur",
                    "issuer_id": "isp-yde-demo",
                },
                "demo-cfp-scol-key": {
                    "actor_id": "scol-cfp-dla",
                    "role": "scolarite",
                    "issuer_id": "cfp-dla-demo",
                },
                "demo-cfp-dir-key": {
                    "actor_id": "dir-cfp-dla",
                    "role": "directeur",
                    "issuer_id": "cfp-dla-demo",
                },
                "demo-admin-key": {
                    "actor_id": "admin-root",
                    "role": "admin",
                    "issuer_id": "*",
                },
            }
        raise RuntimeError(
            "ATT_API_KEYS_JSON est obligatoire lorsque ATT_DEMO_MODE=false."
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
