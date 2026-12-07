# Happ multi-proxy subscription

Раз в 30 минут собирает серверы из всех источников (`config.json -> sources`) и пишет
`output/happ.json`: 20 записей-мультипрокси с автовыбором (leastPing):

- `🇪🇺all auto` — все серверы вместе
- `🇪🇺LTE auto` — только LTE / белые списки
- страны с наибольшим числом серверов (`🇳🇱 Нидерланды 🧟🧬` и т.д.)

Настройки в `config.json`: `max_entries`, `name_suffix`, `max_per_group`, `sources`.
Ссылка для Happ: `https://raw.githubusercontent.com/<user>/<repo>/main/output/happ.json`
