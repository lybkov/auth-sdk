# AGENTS.md — правила разработки `lybkov-auth`

## 1. Основные принципы

- Выполнять задачи самостоятельно и полностью, без промежуточных остановок.
- Использовать исключительно ветку `main` (не создавать дополнительные ветки и не использовать force push).
- Core-пакет `lybkov_auth` не должен зависеть от веб-фреймворков (FastAPI, Django, DRF, Flask).
- Соблюдать принципы безопасности Auth Integration Contract 1.4 и Refresh Recovery Contract 1.0: Fail Closed (1.5s timeout для access validation), идентификация строго по `(issuer, sub)`, защита от SSRF, OAuth Mix-Up, CSRF, Replay Attack, Ed25519 PoP и Session Fixation, отсутствие секретов в логах и исключениях.
- Синхронный (`AuthClient`) и асинхронный (`AsyncAuthClient`) клиенты должны предоставлять эквивалентную функциональность и переиспользовать общую бизнес-логику.

## 2. Стандарты качества

- Удалённый CI/CD для SDK (GitHub Actions, `AUTH_REPO_TOKEN`, отдельные PAT/Deploy Key) **исключён** решением этапа M6.3.2: все проверки выполняются локально единым Quality Gate перед commit и push в `main`.
- Типизация: `mypy --strict src/lybkov_auth` без ошибок.
- Линтер и форматирование: `ruff check src tests examples scripts` без ошибок.
- Тесты: unit-тесты для всех модулей и интеграционные тесты против локального реального Auth (PostgreSQL + Redis), с обязательным прохождением без пропусков (`LYBKOV_REQUIRE_INTEGRATION=1`).
- Официальный `gitleaks` (git + dir на распакованном архиве) должен завершаться с кодом `0`.
- Не добавлять секреты, отчёты, журналы и архивы в Git.
- Перед фиксацией в `main` проверять полный diff, запускать единый локальный Quality Gate (`scripts/local_quality_gate.py`), сборку `python -m build` и проверку установки wheel/sdist и из локального Git-репозитория в чистом окружении.
