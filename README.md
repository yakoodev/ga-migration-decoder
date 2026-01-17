# GA Migration Decoder

Декодер `otpauth-migration://offline?data=...` (перенос из Google Authenticator).

Показывает для каждой записи:
- `issuer`, `name`
- `type` (TOTP/HOTP), `digits`, `algorithm`
- **SECRET (Base32)**
- `otpauth://` URI

> ⚠️ **Безопасность:** это 2FA-секреты. Не делись URL/скриншотами/логами, не подключай аналитику. Серьёзно.

## Демо

Открой GitHub Pages сайта и вставь ссылку вида:

```
otpauth-migration://offline?data=...
```

Поддерживается и вариант, когда передаёшь только `data=...`.

### QR / скриншоты

Можно:
- загрузить картинку с QR (PNG/JPG/WebP)
- перетащить картинку на страницу
- вставить скриншот через **Ctrl+V**

## Как запустить локально

Самый простой способ — любой статический сервер.

### Вариант 1: VS Code Live Server
1. Открой папку проекта.
2. `Go Live`.

### Вариант 2: Python

```bash
python -m http.server 8080
```

Потом открой `http://localhost:8080`.

## Деплой на GitHub Pages

1. Создай репозиторий, например `ga-migration-decoder`.
2. Залей файлы (`index.html`, `app.js`, `README.md`).
3. В GitHub:
   - **Settings → Pages**
   - **Build and deployment**: выбери **Deploy from a branch**
   - **Branch**: `main` и `/ (root)`
4. Сайт станет доступен по адресу:

`https://<username>.github.io/<repo>/`

## Технологии

- protobufjs
- jsQR
- Vanilla JS

## Лицензия

MIT
