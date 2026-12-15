# lybkov-auth (`0.2.1`)

Universal Python SDK (`lybkov_auth`) for centralized Auth (`https://auth.lybkov.ru`, API v1, Integration Contract 1.3), with framework adapters (FastAPI, Django, DRF) and storage adapters (Memory, File, Redis, PostgreSQL, SQLite, Django ORM, SQLAlchemy 2).

## Installation

```bash
# Core only (httpx + joserfc)
pip install "lybkov-auth @ git+ssh://git@github.com/lybkov/auth-sdk.git@v0.2.1"

# With adapters
pip install "lybkov-auth[fastapi,redis] @ git+ssh://git@github.com/lybkov/auth-sdk.git@v0.2.1"
pip install "lybkov-auth[django,drf,postgresql] @ git+ssh://git@github.com/lybkov/auth-sdk.git@v0.2.1"
pip install "lybkov-auth[all] @ git+ssh://git@github.com/lybkov/auth-sdk.git@v0.2.1"
```

## Quick Start

```python
from lybkov_auth import AuthClient, AuthConfig

with AuthClient(
    AuthConfig(
        issuer="https://auth.lybkov.ru",
        application_slug="example",
        application_name="Example",
        application_url="https://example.lybkov.ru",
    )
) as auth:
    auth.initialize()
```

See [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md), [docs/FASTAPI_INTEGRATION.md](docs/FASTAPI_INTEGRATION.md), [docs/DJANGO_INTEGRATION.md](docs/DJANGO_INTEGRATION.md), and [docs/DRF_INTEGRATION.md](docs/DRF_INTEGRATION.md).
