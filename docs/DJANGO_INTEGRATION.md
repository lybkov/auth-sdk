# Интеграция с Django (`lybkov-auth[django]`)

> **Самодостаточная инструкция:** Содержит всё необходимое для подключения Django 4.2 / 5.x (WSGI и ASGI) к центральному Auth (`https://auth.lybkov.ru`).

## 1. Установка

```bash
pip install "lybkov-auth[django] @ git+ssh://git@github.com/lybkov/auth-sdk.git@v0.2.0"
```

## 2. Настройка `settings.py` и `urls.py`

```python
INSTALLED_APPS = [
    # ...
    "lybkov_auth.adapters.django",
]

MIDDLEWARE = [
    # ...
    "lybkov_auth.adapters.django.AuthMiddleware",
]

AUTHENTICATION_BACKENDS = [
    "lybkov_auth.adapters.django.AuthBackend",
    "django.contrib.auth.backends.ModelBackend",
]

LYBKOV_AUTH = {
    "ISSUER": "https://auth.lybkov.ru",
    "APPLICATION_SLUG": "example",
    "APPLICATION_NAME": "Example",
    "APPLICATION_URL": "https://example.lybkov.ru",
    "APPLICATION_VERSION": "0.2.0",
    "REDIRECT_URI": "https://example.lybkov.ru/auth/callback",
    "SCOPES": ("openid", "profile", "email", "offline_access"),
    "CREDENTIALS_STORE": "./data/auth_credentials.json",
    "SESSION_STORE": "redis://:password@127.0.0.1:6379/0",
}
```

При использовании `DjangoORMStorage` выполните миграции SDK явно:

```bash
python manage.py migrate lybkov_auth_django
```

В `urls.py`:

```python
from django.urls import include, path

urlpatterns = [
    path("auth/", include("lybkov_auth.adapters.django.urls")),
]
```

## 3. Защита представлений (FBV, CBV, Sync & Async)

```python
from django.http import JsonResponse
from django.views import View
from lybkov_auth.adapters.django import (
    AuthRequiredMixin,
    auth_required,
    permission_required,
    role_required,
)

@auth_required
def dashboard(request):
    return JsonResponse({"sub": request.auth_user.subject})

@permission_required("items.write")
async def create_item_async(request):
    return JsonResponse({"ok": True})

@role_required("administrator")
def admin_panel(request):
    return JsonResponse({"admin": True})

class ItemsView(AuthRequiredMixin, View):
    required_permissions = ("items.read",)
    def get(self, request):
        return JsonResponse({"items": []})
```

## 4. Сопоставление пользователей и безопасность

- `AuthBackend` связывает пользователей строго по `(issuer, subject)` через модель `AuthUserIdentity`.
- Аккаунты **никогда** не объединяются автоматически по email.
- Прикладная роль `owner` **не** выдаёт `is_superuser` или `is_staff` в Django Admin.
- При `401` / `403` / `503` (включая `429` от Auth) возвращается Fail Closed JSON-ответ без потери локальной сессии при `503`.
