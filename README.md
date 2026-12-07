# Happ multi-proxy subscription

Раз в 30 минут собирает серверы из источников (`config.json -> sources`), раскладывает их по
группам (`groups`) и пишет `output/happ.json` — JSON-массив конфигов Xray, где каждая группа
это мульти-прокси с автовыбором (leastPing).

Ссылка для Happ: `https://raw.githubusercontent.com/<user>/<repo>/main/output/happ.json`

Источник `cezmega`: вставь ссылку в `config.json` (поле `url`), пока она пустая, источник пропускается.
