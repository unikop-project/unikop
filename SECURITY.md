# Безопасность / Security

unikop работает на шлюзе с правами root и управляет его маршрутизацией и iptables, поэтому к уязвимостям мы относимся серьёзно.

## Как сообщить

Не открывайте публичный issue. Сообщите приватно через GitHub: **Security → Report a vulnerability** ([форма](https://github.com/unikop-project/unikop/security/advisories/new)). Опишите версию (`unikop --version`), модель шлюза и версию UniFi Network, шаги воспроизведения и что удаётся получить.

Ответ — в течение недели. Исправление выходит отдельной версией, в `CHANGELOG.md` и в описании релиза уязвимость указывается после выхода исправления.

## Поддерживаемые версии

Исправления выходят для последней опубликованной версии (включая бета-версии `0.x`). Обновляйтесь командой установки из последнего релиза.

## Что входит

- API и страница панели (`/proxy/network/unikop/`): обход авторизации UniFi, CSRF, чтение или запись файлов вне `/data/unikop`.
- Установщик и обновление: подмена кода или ядра, обход проверки SHA-256.
- Генерация конфигов: утечка трафика мимо выбранной секции, утечка ключей.

Уязвимости sing-box, AmneziaWG и UniFi OS — их авторам.

---

**English.** Do not open a public issue; use GitHub's private vulnerability reporting (Security → Report a vulnerability). Include the version, gateway model, UniFi Network version and reproduction steps. Expect an answer within a week; fixes ship in the latest release.
