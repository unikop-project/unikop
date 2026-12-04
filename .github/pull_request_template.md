## Что меняется

<!-- Коротко: что и зачем. Ссылка на issue, если есть. -->

## Проверка

- [ ] `python3 -m unittest discover -s tests -t .`
- [ ] `python3 -m pyflakes unikop tests tools`
- [ ] Панель: `python3 tests/dev_server.py 8800` и `node tests/e2e/smoke.js http://127.0.0.1:8800/` (если менялась панель)
- [ ] На шлюзе (модель, версия Network): <!-- если проверяли -->
- [ ] Запись в `CHANGELOG.md` в разделе «Не выпущено»
- [ ] Панель пересобрана (`python3 panel/build.py`), новые строки переведены (`panel/en.json`, `unikop/i18n_en.py`)
