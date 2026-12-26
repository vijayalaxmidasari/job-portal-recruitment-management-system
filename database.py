import os

import mysql.connector

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def load_env_file(env_path=None):
    """Load key=value pairs from a local .env file without overriding existing env vars."""
    path = env_path or os.path.join(BASE_DIR, ".env")
    if not os.path.isfile(path):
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
                os.environ.setdefault(key, value)


load_env_file()


def get_db_connection():
    db_password = os.environ.get("DB_PASSWORD")
    if db_password is None:
        raise RuntimeError(
            "DB_PASSWORD environment variable is not set. Configure .env before starting the app."
        )

    connection = mysql.connector.connect(
        host=os.environ.get("DB_HOST", "localhost"),
        port=int(os.environ.get("DB_PORT", "3306")),
        user=os.environ.get("DB_USER", "root"),
        password=db_password,
        database=os.environ.get("DB_NAME", "job_portal"),
    )
    return connection
