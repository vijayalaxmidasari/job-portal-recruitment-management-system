import os
import mysql.connector
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def load_env_file(env_path=None):
    path = Path(env_path) if env_path else BASE_DIR / ".env"

    if not path.is_absolute():
        path = BASE_DIR / path

    if not path.is_file():
        return

    with open(path, "r", encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()

            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()

            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]

            if key:
                os.environ[key] = value


load_env_file()


def get_db_connection():
    required_settings = [
        "DB_HOST",
        "DB_USER",
        "DB_PASSWORD",
        "DB_NAME",
    ]

    missing_settings = [
        key for key in required_settings
        if not os.environ.get(key)
    ]

    if missing_settings:
        raise RuntimeError(
            "Missing database settings: " + ", ".join(missing_settings)
        )

    ssl_ca = os.environ.get("DB_SSL_CA")

    if not ssl_ca:
        raise RuntimeError("DB_SSL_CA is not configured in .env.")

    ssl_ca_path = Path(ssl_ca)

    if not ssl_ca_path.is_absolute():
        ssl_ca_path = BASE_DIR / ssl_ca_path

    if not ssl_ca_path.is_file():
        raise FileNotFoundError(
            f"SSL certificate not found: {ssl_ca_path}"
        )

    connection = mysql.connector.connect(
        host=os.environ["DB_HOST"],
        port=int(os.environ.get("DB_PORT", "4000")),
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        database=os.environ["DB_NAME"],
        ssl_ca=str(ssl_ca_path),
        ssl_verify_cert=True,
        ssl_verify_identity=True,
        connection_timeout=15,
        use_pure=True,
    )

    return connection