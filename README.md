# AxottleV2 Agent

Самостоятельная сборка агента для управляемых узлов. Использует [общие контракты](https://github.com/looksmm/AxottleV2-sdk) и включает код резервного копирования и восстановления сайта.

## Сборка и проверка

Используйте версию Go из [go.mod](go.mod).

```sh
go test -race ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o axottle-agent ./cmd/axottle-agent
```

Сборка по умолчанию имеет версию `dev`. Публикация исходного кода не обновляет установленные агенты и не меняет ключи доверия. Канал релизов AxottleV2 пока не включён.

## Происхождение

Модуль выделен из [AxottleV2](https://github.com/looksmm/AxottleV2/tree/b2ef237f32927aed9dd56c83cb9b732658d4459d), открытого форка [Axottle/axottle](https://github.com/Axottle/axottle) на базе [looksmm/axottle](https://github.com/looksmm/axottle). Сохранены [авторство и лицензия MIT](LICENSE).
