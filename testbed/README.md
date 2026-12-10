# testbed

Стенд для проверки Marevo целиком.

| Файл | Назначение |
| --- | --- |
| `netns-e2e.sh` | Сквозная проверка на одной Linux-машине: узел и клиент в двух сетевых пространствах имён |

## Сквозная проверка на одной машине

```bash
GOOS=linux go build -o bin/ ./cmd/...
sudo ./testbed/netns-e2e.sh ./bin
```

Три пространства имён:

```
mcli ── 192.168.100.0/24 ── mnode ── 198.51.100.0/24 ── mnet
клиент                      узел                      «интернет»
```

`mnet` ничего не знает о сети туннеля, поэтому любой ответ из него
доказывает, что работают туннель, пересылка и NAT. Скрипт проверяет:

1. маршруты клиента: «интернет» — в туннель, адрес узла — мимо;
2. ping клиент → узел и узел → клиент через туннель;
3. ping клиент → «интернет» через NAT узла;
4. загрузку 2 МБ по HTTP с проверкой sha256;
5. отказ на TCP-порт 25;
6. перезапуск узла: таблица nftables убрана, клиент переподключился;
7. выход клиента: маршрут к узлу убран.

В конце печатает логи и `PASS`; при сбое — логи и `FAIL`. Всё созданное
удаляется при выходе. Нужны `iproute2`, `iputils-ping`, `nftables`,
`curl`, `python3`.

## Две VM на Mac (Multipass)

Узел `node` 192.168.252.2, клиент `client` 192.168.252.3; папка
`~/marevo-bin` на Mac смонтирована в обе VM как `/home/ubuntu/bin`.

На Mac, из корня репозитория:

```bash
GOOS=linux GOARCH=arm64 go build -o ~/marevo-bin/ ./cmd/...
```

На узле:

```bash
multipass shell node
cd ~ && ~/bin/marevo-ctl genkey -out node.key      # запомни публичный ключ
```

На клиенте:

```bash
multipass shell client
cd ~ && ~/bin/marevo-ctl genkey -out client.key    # запомни публичный ключ
```

На узле, подставив ключ клиента:

```bash
echo "<ключ клиента> 10.77.0.2 client-vm" > peers.txt
sudo ~/bin/marevo-node -key node.key -peers peers.txt
```

На клиенте, подставив ключ узла:

```bash
sudo ~/bin/marevo-client -server 192.168.252.2:51820 -server-key <ключ узла> -key client.key
```

Во втором окне клиента:

```bash
ping 10.77.0.1
```

### Интернет через узел

Узлу нужен `nftables` (`which nft`, иначе `sudo apt install nftables`).
Клиент по умолчанию ведёт через туннель весь IPv4-трафик; DNS тоже, если
добавить `-dns 1.1.1.1`. Проверка на клиенте:

```bash
ip route get 1.1.1.1        # должно быть dev marevo0
curl -sI https://example.com | head -1
```

На узле видно, что трафик клиента идёт через туннель:

```bash
sudo tcpdump -ni marevo0 -c 10
```
