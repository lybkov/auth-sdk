# Интеграция с Django REST Framework (`lybkov-auth[drf]`)

> **Самодостаточная инструкция:** Подключение DRF APIView, GenericAPIView и ViewSet к центральному Auth (`https://auth.lybkov.ru`).

## 1. Установка

```bash
pip install "lybkov-auth[drf] @ git+ssh://git@github.com/lybkov/auth-sdk.git@v0.2.0"
```

## 2. Настройка `settings.py`

```python
INSTALLED_APPS = [
    # ...
    "rest_framework",
    "lybkov_auth.adapters.django",
]

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "lybkov_auth.adapters.drf.AuthAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "lybkov_auth.adapters.drf.IsAuthAuthenticated",
    ],
    "EXCEPTION_HANDLER": "lybkov_auth.adapters.drf.auth_exception_handler",
}
```

## 3. Защита ViewSet и APIView

```python
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.viewsets import ViewSet
from lybkov_auth.adapters.drf import (
    HasAuthPermission,
    HasAuthRole,
    IsAuthAuthenticated,
)

class ItemsViewSet(ViewSet):
    permission_classes = [IsAuthAuthenticated, HasAuthPermission]
    auth_permissions_by_action = {
        "list": "items.read",
        "retrieve": "items.read",
        "create": "items.write",
        "destroy": "items.delete",
    }

    def list(self, request):
        return Response({"subject": request.user.subject, "items": []})

class AdminView(APIView):
    permission_classes = [IsAuthAuthenticated, HasAuthRole]
    auth_role = "administrator"

    def get(self, request):
        return Response({"ok": True})

class HealthView(APIView):
    permission_classes = [AllowAny]
    def get(self, request):
        return Response({"status": "ok"})
```

## 4. Безопасность DRF

- Для cookie-based сессий обязателен заголовок CSRF (`X-CSRF-Token`) на изменяющих методах (`POST`/`PUT`/`PATCH`/`DELETE`).
- При недоступности Auth (`503` / `429` / timeout) возвращается `503 Service Unavailable` (`AuthUnavailableAPIException`) без завершения сессии пользователя.
- Ошибки `AuthAuthentication` не откатываются в анонимный доступ.
