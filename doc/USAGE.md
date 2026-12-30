# Usage

## Requirements

- Python 3.10 or higher
- A compatible CertStream server ("lite" format: `message_type`, `data.leaf_cert.all_domains`, etc.), for example a local instance of [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go)
- Dependencies: `websockets`, `tldextract`, `PyYAML`, `aiohttp`

## Run without Docker

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python main.py --url ws://localhost:8080/ --threshold 50
```

| Option | Default | Description |
|---|---|---|
| `--url` | `$CERTSTREAM_URL` or `ws://localhost:8080/` | CertStream server |
| `--threshold` | `50` | Minimum score to raise an alert |
| `--dedup-ttl` | `86400` | Time before a domain can alert again (s), `0` to disable |
| `--whitelist` | `src/data/whitelist.yaml` | YAML file of whitelist regexes |
| `--host` | `127.0.0.1` | Stream server bind address |
| `--port` | `8000` | Stream server port |
| `--queue-size` | `10000` | Queue capacity |
| `--workers` | `1` | Number of engine consumers |
| `--stats-interval` | `60` | Statistics log period (s) |
| `--verbose` | disabled | DEBUG logs |

Use `--threshold 0 --dedup-ttl 0` to see every domain with its score, handy to test the pipeline end to end.

## Run with Docker

```bash
docker compose up -d --build
docker compose logs -f vigil
```

`docker-compose.yml` starts two services: `certstream` (certstream-server-go) and `vigil`, which connects to it through `CERTSTREAM_URL=ws://certstream:8080/`. Alerts are exposed on port 8000 (`/stream`); Vigil stores nothing. The threshold, the number of workers and the deduplication time are set with `VIGIL_THRESHOLD`, `VIGIL_WORKERS` and `VIGIL_DEDUP_TTL`:

```bash
VIGIL_THRESHOLD=0 VIGIL_DEDUP_TTL=0 docker compose up -d
curl -N http://localhost:8000/stream
```

To use an existing CertStream server, run only the image: `docker build -t vigil . && docker run --rm -p 8000:8000 vigil --host 0.0.0.0 --url ws://host:8080/`.

## Alert stream

Vigil stores nothing: detections are exposed live, and the consumer decides how to store them.

| Route | Description |
|---|---|
| `GET /stream` | Server-Sent Events. One `data: <alert JSON>` event per detection (format in the [README](../README.md#what-an-alert-looks-like)), plus a `: keepalive` comment every 15 s |
| `GET /health` | `{"status": "ok", "clients": <connected clients>}` |

```bash
curl -N http://localhost:8000/stream
```

- An alert raised while no client is connected is lost, but it does not hold back the next alert for the same domain.
- Each client has a bounded buffer (1000 alerts). A client that reads too slowly loses alerts, and the pipeline is never blocked.
- No authentication. By default the server listens on `127.0.0.1`; the Docker image listens on `0.0.0.0` and `docker-compose.yml` publishes port 8000. Restrict it (`127.0.0.1:8000:8000`) or put it behind a reverse proxy if the network is not trusted.

## Repeated alerts

The same certificate appears in several CT logs, first as a precertificate then as the final one, and one domain often has several certificates (`www.`, other subdomains, renewals). Vigil sends the first alert and holds back the next ones for 24 hours (`--dedup-ttl`).

- **Grouping.** Alerts are grouped by registered domain: `www.paypal-login.com` repeats `paypal-login.com`.
- **Shared hosts.** Where anyone can get a subdomain (`github.io`, `wasmer.app`), each customer counts as a separate domain. The list is the private section of the Public Suffix List plus `src/data/shared_hosts.yaml`. Do not add a domain with a single owner to this file: each of its subdomains would alert.
- **Higher score.** An alert that scores higher than the last one sent for the domain goes out at once.
- **Count.** `suppressed` is the number of alerts held back since the previous one for the domain. The periodic log line gives the totals: `alerts=... suppressed=...`.
- **Memory only.** Vigil remembers the last 100,000 domains. A restart clears them, so a domain can alert again.

## Whitelist

`src/data/whitelist.yaml` contains regular expressions: an FQDN matching any of them is never scored (score 0, no rule executed). Regexes are case-insensitive and applied with `re.search`: anchor them with `^` and `$`.

```yaml
patterns:
- '(^|\.)(admin-)?(rs-)?mcas(-df)?\.ms$'
```

An invalid regex aborts startup with a message naming the faulty pattern. Another file can be supplied with `--whitelist path.yaml`.

The whitelist is global. For an official brand domain, prefer adding the domain to `src/data/brands_legits_domain.yaml`, then re-run `python scripts/generate_typosquats.py` then `python scripts/generate_common_words.py` to also exclude its TLD variants.
