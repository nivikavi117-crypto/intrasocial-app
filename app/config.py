"""Application configuration for IntraSocial."""

from dataclasses import dataclass
from pathlib import Path
import os


BASE_DIR = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    """Runtime settings resolved from environment variables."""

    app_name: str = "IntraSocial"
    data_dir: Path = Path(os.getenv("INTRASOCIAL_DATA_DIR", str(BASE_DIR / "data")))
    db_path: Path = Path(os.getenv("INTRASOCIAL_DB_PATH", str(BASE_DIR / "data" / "intrasocial.db")))
    server_secret_path: Path = Path(
        os.getenv("INTRASOCIAL_SECRET_PATH", str(BASE_DIR / "data" / "server.key"))
    )
    api_host: str = os.getenv("INTRASOCIAL_API_HOST", "0.0.0.0")
    api_port: int = int(os.getenv("INTRASOCIAL_API_PORT", "8000"))
    ui_host: str = os.getenv("INTRASOCIAL_UI_HOST", "0.0.0.0")
    ui_port: int = int(os.getenv("INTRASOCIAL_UI_PORT", "8501"))
    api_base_url: str = os.getenv("INTRASOCIAL_API_URL", "http://127.0.0.1:8000")
    token_ttl_seconds: int = int(os.getenv("INTRASOCIAL_TOKEN_TTL", "86400"))
    default_feed_batch_size: int = int(os.getenv("INTRASOCIAL_FEED_BATCH_SIZE", "10"))
    ssl_certfile: str = os.getenv("SSL_CERTFILE", "")
    ssl_keyfile: str = os.getenv("SSL_KEYFILE", "")
    allowed_email_domain: str = os.getenv(
        "INTRASOCIAL_ALLOWED_EMAIL_DOMAIN", "@yourcollege.edu.in"
    ).strip().lower()
    college_invite_code: str = os.getenv("INTRASOCIAL_INVITE_CODE", "CAMPUS2026")
    login_rate_limit: int = 12
    login_rate_window_seconds: int = 300


def get_settings() -> Settings:
    """Return current Settings, ensuring the data directory exists."""
    data_dir = Path(os.getenv("INTRASOCIAL_DATA_DIR", str(BASE_DIR / "data")))
    db_path = Path(os.getenv("INTRASOCIAL_DB_PATH", str(data_dir / "intrasocial.db")))
    secret_path = Path(os.getenv("INTRASOCIAL_SECRET_PATH", str(data_dir / "server.key")))
    api_port = int(os.getenv("INTRASOCIAL_API_PORT", "8000"))
    ui_port = int(os.getenv("INTRASOCIAL_UI_PORT", "8501"))
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return Settings(
        data_dir=data_dir,
        db_path=db_path,
        server_secret_path=secret_path,
        api_host=os.getenv("INTRASOCIAL_API_HOST", "0.0.0.0"),
        api_port=api_port,
        ui_host=os.getenv("INTRASOCIAL_UI_HOST", "0.0.0.0"),
        ui_port=ui_port,
        api_base_url=os.getenv("INTRASOCIAL_API_URL", f"http://127.0.0.1:{api_port}"),
        token_ttl_seconds=int(os.getenv("INTRASOCIAL_TOKEN_TTL", "86400")),
        default_feed_batch_size=int(os.getenv("INTRASOCIAL_FEED_BATCH_SIZE", "10")),
        ssl_certfile=os.getenv("SSL_CERTFILE", ""),
        ssl_keyfile=os.getenv("SSL_KEYFILE", ""),
        allowed_email_domain=os.getenv(
            "INTRASOCIAL_ALLOWED_EMAIL_DOMAIN", "@yourcollege.edu.in"
        ).strip().lower(),
        college_invite_code=os.getenv("INTRASOCIAL_INVITE_CODE", "CAMPUS2026"),
    )
