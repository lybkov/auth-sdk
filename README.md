# lybkov-auth

Universal Python SDK (`lybkov_auth`) for centralized Auth (`https://auth.lybkov.ru`, API v1, Integration Contract 1.3).

## Installation

```bash
pip install git+ssh://git@github.com/lybkov/auth-sdk.git@v0.1.0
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

See [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) for complete documentation.
