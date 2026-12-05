# Тестнет Artex

Как запустить сеть Artex: цепочку разработчика на одном компьютере, локальный
тестнет из нескольких процессов, сеть из четырёх серверов и то же самое в Docker.
Как пользоваться обозревателем, кошельком, SDK и краном.

Все команды выполняются из корня репозитория.

| Что | Когда | Раздел |
|---|---|---|
| `artex-node dev` | разработка контрактов и приложений: один узел, мгновенный старт | [1](#1-цепочка-разработчика-artex-node-dev) |
| `scripts/local-testnet.sh` | проверить консенсус: 4 валидатора на одной машине | [2](#2-локальный-тестнет) |
| `artex-node testnet --hosts …` | настоящая сеть: 4 сервера | [3](#3-тестнет-на-четырёх-серверах) |
| `docker compose` | 4 валидатора и обозреватель в контейнерах | [4](#4-docker) |

## 0. Сборка

Нужен Rust 1.97.0 (версия закреплена в `rust-toolchain.toml`, `rustup` поставит её сам)
и компилятор C (`gcc` или `clang`) для криптографических зависимостей.

```bash
cargo build --release -p artex-node -p artex-wallet
export PATH="$PWD/target/release:$PATH"
artex-node info          # параметры протокола и состояние модулей
```

Два исполняемых файла:

- `artex-node` — узел: `keygen`, `init`, `dev`, `run`, `testnet`, `info`;
- `artex-wallet` — консольный кошелёк поверх JSON-RPC: `new`, `address`, `public-key`,
  `balance`, `send`, `deploy`, `call`, `receipt`.

Уровень журнала задаётся переменной `RUST_LOG` (по умолчанию `info`), например
`RUST_LOG=artex_node=debug,artex_consensus=debug`.

## 1. Цепочка разработчика (`artex-node dev`)

Один валидатор, сети нет, блоки выпускаются сами каждые `--block-time` мс. Аналог
`anvil` / `hardhat node`.

```bash
artex-node dev                       # RPC на http://127.0.0.1:8545, chain id 1337
artex-node dev --block-time 200 --accounts 10 --balance 1000000
artex-node dev --fund 0xВАШ_АДРЕС=5000   # добавить свой адрес в генезис
artex-node dev --data-dir ./devchain     # сохранять цепочку между запусками
```

При старте узел печатает адреса и seed тестовых аккаунтов. Seed — это содержимое
файла ключа для `artex-wallet` и SDK:

```bash
echo -n "<seed из вывода dev>" > dev0.key
artex-wallet balance 0x…               # баланс любого адреса
artex-wallet send --key dev0.key --to 0x… --value 1.5
```

Ключи dev-режима детерминированы и общеизвестны: **никогда не используйте их вне
dev-цепочки**.

## 2. Локальный тестнет

Четыре валидатора — четыре процесса на `127.0.0.1` с настоящим BFT-консенсусом
(Tendermint) и сетью.

```bash
scripts/local-testnet.sh                       # 4 валидатора в ./testnet
scripts/local-testnet.sh --validators 7 --full-nodes 1 --out /tmp/net
scripts/local-testnet.sh --reset               # удалить старую цепочку и начать заново
```

Скрипт собирает бинарники (или берёт готовый из `ARTEX_NODE=/путь/к/artex-node`),
генерирует тестнет, если его ещё нет, запускает узлы и останавливает их все по Ctrl-C
или когда падает любой из них. Журналы — `testnet/node0.log`, `testnet/node1.log`, …

| Узел | P2P | RPC |
|---|---|---|
| node0 | 127.0.0.1:30333 | http://127.0.0.1:8545 |
| node1 | 127.0.0.1:30334 | http://127.0.0.1:8546 |
| node*N* | 30333 + *N* | 8545 + *N* |

То же вручную:

```bash
artex-node testnet --validators 4 --out testnet
artex-node run --config testnet/node0/config.toml    # и так для node1…node3
```

Сеть переживает остановку одного валидатора из четырёх: у оставшихся трёх 3/4
голосов, а кворум — больше 2/3. При двух остановленных блоки не выпускаются, пока
один из них не вернётся. Перезапущенный узел догоняет сеть сам.

### Что генерирует `artex-node testnet`

```text
testnet/
  genesis.json          генезис: chain id, валидаторы, баланс крана
  faucet.key            ключ крана (см. раздел 7)
  node0/                сначала валидаторы, затем полные узлы (--full-nodes)
    config.toml         адреса, соседи, таймауты консенсуса
    genesis.json        копия, чтобы каталог узла можно было перенести отдельно
    validator.key       ключ валидатора (только у валидаторов) — секрет
    node.key            сетевой ключ узла (идентификатор в P2P)
    data/               появляется при запуске: база (chain.redb) и WAL консенсуса
```

Параметры: `--chain-id` (по умолчанию 7777), `--faucet-coins` (100 000 000),
`--block-time` (мс, пауза после коммита), `--p2p-port`, `--rpc-port`, `--full-nodes`,
`--hosts`. Генератор никогда не перезаписывает существующий тестнет.

## 3. Тестнет на четырёх серверах

### Генерация (на своём компьютере)

```bash
artex-node testnet --validators 4 --out net \
  --hosts 203.0.113.10,203.0.113.11,203.0.113.12,203.0.113.13
```

`--hosts` — один адрес на узел, по порядку (валидаторы, затем полные узлы): IP или
DNS-имя. Каждый узел слушает `0.0.0.0:30333` (P2P) и `0.0.0.0:8545` (RPC) и
подключается к остальным по их адресам.

### Раскладка по серверам

```bash
for i in 0 1 2 3; do
  scp -r net/node$i  artex@server$i:/var/lib/artex/
  scp target/release/artex-node target/release/artex-wallet artex@server$i:/usr/local/bin/
done
```

На каждый сервер копируется **только свой** каталог `node$i`. `faucet.key` и общий
каталог `net/` остаются у оператора.

### Порты

- `30333/tcp` — P2P, должен быть открыт для остальных валидаторов;
- `8545/tcp` — JSON-RPC. Открывайте наружу только на узлах, которые обслуживают
  пользователей; лучше — за обратным прокси с TLS и ограничением частоты запросов.
  Чтобы закрыть RPC совсем, поставьте `[rpc] enabled = false` или
  `listen = "127.0.0.1:8545"`.

### Запуск как службы (systemd)

```ini
# /etc/systemd/system/artex-node.service
[Unit]
Description=Artex node
After=network-online.target
Wants=network-online.target

[Service]
User=artex
ExecStart=/usr/local/bin/artex-node run --config /var/lib/artex/node0/config.toml
Restart=on-failure
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=30
Environment=RUST_LOG=info
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now artex-node
journalctl -u artex-node -f
```

Узел корректно завершается по SIGTERM/Ctrl-C. Если движок консенсуса остановился
из-за ошибки (например, отказ диска), `artex-node run` завершается с ошибкой, и
systemd (или Docker) перезапускает его.

### Полный узел

Узел без `validator_key` (или с ключом не из генезиса) не голосует и следует за
сетью через синхронизацию блоков. Его можно добавить в любой момент: скопируйте
`genesis.json`, напишите `config.toml` с адресами валидаторов в `bootstrap` и
запустите `artex-node run`. Новый узел скачает всю цепочку, проверяя каждый блок
и сертификат коммита.

### `config.toml`

```toml
data_dir = "data"                  # относительные пути — от каталога config.toml
genesis = "genesis.json"
validator_key = "validator.key"    # нет у полных узлов

[p2p]
listen = "0.0.0.0:30333"
bootstrap = ["203.0.113.11:30333", "203.0.113.12:30333", "203.0.113.13:30333"]
node_key = "node.key"              # по умолчанию <data_dir>/node.key (создаётся сам)
max_peers = 50

[rpc]
enabled = true
listen = "0.0.0.0:8545"
cors = ["*"]                       # источники для браузера (обозреватель, dApp)

[consensus]                        # миллисекунды
block_time_ms = 1000               # пауза между коммитом и следующей высотой
propose_timeout_ms = 3000          # ожидание предложения в раунде 0
prevote_timeout_ms = 1000
precommit_timeout_ms = 1000
timeout_delta_ms = 500             # прибавка к таймаутам за каждый раунд
rebroadcast_ms = 1000              # повторная рассылка своих голосов
```

Таймауты должны быть одинаковыми у всех валидаторов. В сети с задержками больше
~100 мс увеличьте `propose_timeout_ms` и таймауты голосования.

### Ключи и WAL — правила безопасности

- `validator.key` — секрет валидатора. Храните резервную копию в надёжном месте.
- **Никогда не запускайте один `validator.key` на двух узлах одновременно** и не
  копируйте `data/consensus-wal` между узлами: валидатор подпишет два разных блока
  на одной высоте (это фиксируется как доказательство нарушения).
- При переносе валидатора на другой сервер сначала полностью остановите старый узел,
  затем перенесите весь каталог узла вместе с `data/`.
- `node.key` можно потерять без последствий: узел создаст новый и получит новый
  сетевой идентификатор.

## 4. Docker

```bash
docker compose -f docker/docker-compose.yml up -d --build
docker compose -f docker/docker-compose.yml logs -f node0
docker compose -f docker/docker-compose.yml ps
```

Что запускается:

| Сервис | Что делает | Порт на хосте |
|---|---|---|
| `init` | при первом старте генерирует тестнет в том `testnet` и завершается | — |
| `node0` … `node3` | валидаторы (`artex-node run`) | RPC 8545, 8546, 8547, 8548 |
| `explorer` | обозреватель блоков (nginx, статические файлы `explorer/`) | 8080 |

Порты опубликованы только на `127.0.0.1`. Чтобы открыть RPC наружу, замените
`"127.0.0.1:8545:8545"` на `"8545:8545"` в `docker/docker-compose.yml`.

Остановка и сброс:

```bash
docker compose -f docker/docker-compose.yml stop node3     # один валидатор: сеть работает
docker compose -f docker/docker-compose.yml start node3    # догонит сеть сам
docker compose -f docker/docker-compose.yml down           # остановить всё, цепочка сохраняется
docker compose -f docker/docker-compose.yml down -v        # удалить цепочку и ВСЕ ключи
```

Образ отдельно (многоэтапная сборка, во время выполнения — `debian:trixie-slim`,
пользователь без root):

```bash
docker build -f docker/Dockerfile -t artex-node:local .
docker run --rm artex-node:local info
docker run --rm --entrypoint artex-wallet artex-node:local --help
```

Параметры: `CHAIN_ID` (по умолчанию 7777, только при первой генерации) и
`RUST_LOG`, например `RUST_LOG=debug docker compose -f docker/docker-compose.yml up -d`.

## 5. Обозреватель блоков

Статическая страница в `explorer/` (подробности — `explorer/README.md`).

- Docker: http://127.0.0.1:8080
- Без Docker: откройте `explorer/index.html` в браузере или
  `python3 -m http.server 8080 --directory explorer`.

В поле **«Узел RPC»** вверху укажите адрес узла (по умолчанию
`http://127.0.0.1:8545`) или передайте его в адресе страницы:
`http://127.0.0.1:8080/?rpc=http://127.0.0.1:8546`. Узел должен разрешать CORS:
сгенерированные конфиги содержат `cors = ["*"]`, `artex-node dev` — тоже.

## 6. Кошелёк и SDK

### `artex-wallet`

```bash
artex-wallet new alice.key                      # новый ключ ML-DSA-65 (файл 0600)
artex-wallet address alice.key
artex-wallet --rpc http://127.0.0.1:8545 balance 0x…
artex-wallet send --key alice.key --to 0x… --value 2.5          # монеты: 2.5, 10gwei, 100wei
artex-wallet deploy --key alice.key \
  --bytecode crates/execution/tests/fixtures/ArtexToken.hex \
  --sig "constructor(uint256)" 1000000
artex-wallet call --to 0xТОКЕН --sig "balanceOf(address)" 0x…
artex-wallet send --key alice.key --to 0xТОКЕН --sig "transfer(address,uint256)" 0x… 250
artex-wallet receipt 0xХЕШ
```

Кошелёк сам берёт у узла chain id, nonce, комиссии (`2 × base fee + чаевые`) и
оценку газа (+20 % для вызовов контрактов). К первой транзакции аккаунта он
прикладывает публичный ключ (1952 байта): после включения в блок ключ хранится
в цепочке, и дальше транзакции идут без него. Переопределения: `--gas-limit`,
`--max-fee`, `--tip` (в gwei), `--nonce`, `--no-wait`, `--timeout`.

### TypeScript SDK (`sdk/`)

```ts
import { Wallet, parseUnits } from '@artex/sdk';
import { readFileSync } from 'node:fs';

// Файл ключа artex-wallet — это seed в hex: тот же ключ и адрес.
const seedHex = readFileSync('alice.key', 'utf8').trim();
const wallet = Wallet.fromSeed(seedHex, 'http://127.0.0.1:8545');
const sent = await wallet.sendTransaction({ to: '0x…', value: parseUnits('1.5') });
const receipt = await sent.wait();                     // status: 1n — успех
```

Подробности — `sdk/README.md`. Файл ключа одинаковый у узла, `artex-wallet` и SDK:
32-байтовый seed в hex.

## 7. Кран (faucet)

При генерации тестнета на адрес `faucet.key` начисляется `--faucet-coins` монет
(по умолчанию 100 000 000). Кран — это обычная транзакция с этого ключа.

```bash
# локально / на сервере оператора
artex-wallet --rpc http://127.0.0.1:8545 send --key testnet/faucet.key --to 0xАДРЕС --value 100

# в Docker
docker compose -f docker/docker-compose.yml exec node0 \
  artex-wallet --rpc http://node0:8545 send --key /testnet/faucet.key --to 0xАДРЕС --value 100
```

Порядок выдачи в публичном тестнете:

1. Участник создаёт ключ (`artex-wallet new me.key`) и присылает **только адрес**
   (`artex-wallet address me.key`) — в issue или чат проекта.
2. Оператор крана отправляет фиксированную сумму (например, 100 монет) не чаще раза
   в сутки на адрес и записывает хеш транзакции в ответ.
3. Участник проверяет: `artex-wallet balance 0xАДРЕС` или обозреватель.

`faucet.key` хранится только у оператора (не на валидаторах). Если ключ утёк —
перераспределите остаток на новый ключ одной транзакцией.

## 8. Проверка, что сеть жива

```bash
curl -s -X POST -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' \
  http://127.0.0.1:8545
```

Высота должна расти на всех узлах одинаково. В журнале валидатора каждые
`block_time_ms` + раунд голосования появляется `committed block`. Сообщения
`sync response rejected` или `consensus message dropped` от отдельных узлов не
опасны: узел-нарушитель на время исключается.

## 9. Ограничения прототипа

- Набор валидаторов задаётся в генезисе и не меняется (нет стейкинга).
- Пул транзакций — в памяти: при перезапуске узла неподтверждённые транзакции
  теряются (кошелёк можно просто запустить ещё раз).
- Нет бана узлов: нарушитель только временно исключается из синхронизации.
- Если голову валидатора продвинула синхронизация блоков (узел сильно отстал),
  движок консенсуса узнаёт об этом из следующего решения соседей; в журнале может
  появиться одна ошибка `application head differs from the committed block` —
  на безопасность это не влияет.
