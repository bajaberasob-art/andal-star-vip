"""Choose the PostgreSQL driver installed by requirements.txt."""


def database_url(value: str) -> str:
    scheme, separator, rest = value.partition("://")
    if separator and scheme in {"postgres", "postgresql", "postgresql+psycopg"}:
        return "postgresql+psycopg2://" + rest
    return value
