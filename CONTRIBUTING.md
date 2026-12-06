# Участие / Contributing

## Окружение

Нужны Python 3.9+ (как на шлюзах UniFi OS 4) и, для панели, Node.js 18+. Зависимостей у кода нет: только стандартная библиотека.

```sh
python3 -m unittest discover -s tests -t .      # тесты, шлюз не нужен
python3 -m pyflakes unikop tests tools           # pip install pyflakes
python3 tests/dev_server.py 8800                 # панель с демо-данными: http://127.0.0.1:8800/
node tests/e2e/smoke.js http://127.0.0.1:8800/   # npm i playwright && npx playwright install chromium
node tests/e2e/ux.js http://127.0.0.1:8800/      # проверки поведения панели (ничего не применяет)
```

Тесты не трогают систему: всё, что обращается к шлюзу (`systemctl`, `iptables`, `wg`), подменяется.

## Правила

- Изменения поведения — с тестом.
- Панель правится в `panel/` (`head.html` — стили и разметка, `N-*.js` — скрипты по порядку), затем `python3 panel/build.py` собирает `unikop/panel/index.html`. Собранный файл коммитится вместе с исходниками: шлюзу не нужна сборка. Тест проверяет, что он не устарел.
- Новые строки — на русском в коде; перевод панели в `panel/en.json`, сообщений сервера и CLI — в `unikop/i18n_en.py`. Тесты проверяют, что ничего не забыто.
- Запись в `CHANGELOG.md` → «Не выпущено».
- Изменения встраивания в UniFi (`unikop/uipatch.py`) проверяйте на реальной версии Network и укажите её в PR.

## Ветки

- **`dev`** — разработка. Сюда приходят все изменения; CI проверяет каждый push. Тестовая сборка для шлюза: `python3 tools/release.py --dev` → `dist/unikop-<версия>-dev.<коммит>.zip`.
- **`main`** — стабильная ветка, ветка по умолчанию. В неё попадает только проверенное из `dev` (PR `dev → main` или fast-forward), и только из неё выпускаются релизы.

Ставить dev-сборку на шлюз — в панели: Настройки → «Обновления» → канал «Бета (dev)» (последний коммит `dev` с GitHub), или вручную:

```sh
scp unikop-*-dev.*.zip root@<IP шлюза>:/tmp/
ssh root@<IP шлюза> 'cd /tmp && rm -rf unikop && python3 -m zipfile -e unikop-*-dev.*.zip . && sh unikop/install.sh'
```

## Версии и релизы

Версия — `unikop/__init__.py` (SemVer, бета — `0.1.0-beta.N`). Релиз:

1. Перенести «Не выпущено» в `## [X.Y.Z] — дата` в `CHANGELOG.md`, поднять `__version__`.
2. `python3 tools/release.py --tag vX.Y.Z` — локальная проверка: соберёт файлы релиза в `dist/release/`.
3. Влить `dev` в `main` и запустить **Actions → Release → Run workflow** на `main` (тег `vX.Y.Z` создастся сам) — или поставить тег вручную: `git tag -a vX.Y.Z -m "unikop X.Y.Z" && git push origin vX.Y.Z`.

GitHub Actions (`.github/workflows/release.yml`) прогонит тесты и опубликует релиз: архив кода, `install.sh` с вписанными версией и SHA-256 архива, `SHA256SUMS`. Версии с `-alpha/-beta/-rc` публикуются как pre-release.
