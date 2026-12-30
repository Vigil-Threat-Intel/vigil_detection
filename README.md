<picture>
  <source media="(prefers-color-scheme: dark)" srcset="doc/assets/banner-dark.svg">
  <img src="doc/assets/banner-light.svg" alt="Phishing sites need a certificate. Vigil sees it issued." width="100%">
</picture>

# Vigil

![Version 0.1](https://img.shields.io/badge/version-0.1-17231f)
[![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-17231f)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10+-17231f)

Vigil reads Certificate Transparency logs in real time, scores every new domain for brand impersonation, and streams the alerts as JSON with the reason for each one.

> [!NOTE]
> Vigil is at version 0.1. Rules and scores may still change.

## Run it

```bash
git clone https://github.com/Vigil-Threat-Intel/vigil_detection.git && cd vigil_detection
docker compose up -d --build
curl -N http://localhost:8000/stream
```

This starts Vigil and its certificate feed, [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go). Alerts appear as soon as a suspicious domain gets a certificate.

> [!WARNING]
> The stream has no authentication, and `docker-compose.yml` publishes port 8000 on every network interface. On an exposed server, change the port to `127.0.0.1:8000:8000` or use a reverse proxy.

## What an alert looks like

```json
{
  "timestamp": "2026-12-29T09:00:00+00:00",
  "domain": "login.paypa1-secure.xyz",
  "root": "paypa1-secure",
  "subdomain": "login",
  "tld": "xyz",
  "score": 60,
  "reasons": [
    "look-alike of paypal.com in root of paypa1-secure.xyz: paypa1",
    "phishing keywords in domain: login, secure"
  ],
  "issuer": "Let's Encrypt",
  "serial": "04AB...",
  "cert_type": "X509",
  "suppressed": 0
}
```

Each domain alerts once every 24 hours, or sooner if its score rises. `suppressed` counts the alerts held back since the previous one ([details](doc/USAGE.md#repeated-alerts)).

The stream sends each alert on a single line. Vigil stores nothing: to keep alerts on disk, use [vigil-archiver](https://github.com/Vigil-Threat-Intel/vigil-archiver).

## How it works

```mermaid
flowchart LR
    A[CT logs] --> B[Certstream]
    B -- WebSocket --> C[Queue]
    subgraph Vigil
        C --> D[Parse] --> E[Score] -- "score ≥ 50" --> F[Deduplicate]
    end
    F --> G["GET /stream"]
    G --> H[Your tool]
```

Each rule that matches adds points. At 50, Vigil raises an alert.

| Rule | Points | Example |
|---|---|---|
| Known typosquat | 60, or 30 if weak | `paypa1.com` |
| Brand in subdomain | 40 | `paypal.login.example.xyz` |
| Brand or look-alike in root | 40, or 20 if the brand is a common word | `paypal-login.com` |
| Phishing keywords | 10 or 20 each, 40 at most | `secure-login.example.xyz` |

Whitelisted domains and official brand domains score zero. Keywords never raise an alert alone.

## Known limits

- **Names only.** Vigil does not fetch or inspect the site.
- **A fixed brand list.** The brand rules cover 503 brands.
- **Accuracy.** Precision and recall have not been measured yet. An alert is a signal, not a verdict.

## Documentation

- [Usage](doc/USAGE.md): options, Docker settings, stream endpoint, whitelist
- [Heuristics](HEURISTICS.md): formal definition of every rule
- [Architecture](doc/ARCHITECTURE.md): modules, execution model, code conventions

## License

[MIT + No Claude License (MITNC-1.0)](LICENSE). MIT-style rights for everyone except Anthropic and its affiliates. This is a source-available license, not an OSI-approved open source license.
