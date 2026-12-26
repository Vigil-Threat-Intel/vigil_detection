# Decision tree: how Vigil handles a domain

This document follows a domain from the CertStream feed to the alert or the drop. The formal rule definitions are in [HEURISTICS.md](../HEURISTICS.md).

**In short**: each domain goes through four rules, whose points are summed. If the total reaches the threshold (50 by default, `--threshold`), an alert is raised. Otherwise the domain is discarded without a trace.

## 1. Overview

```mermaid
flowchart TD
    A([CertStream message]) --> B{"Valid certificate,<br/>not a CA?"}
    B -- no --> X1[/Ignored/]
    B -- yes --> C["Cleaning: lowercase, no *. or trailing dot<br/>Deduplication within the certificate"]
    C --> D{"Queue full?"}
    D -- yes --> X2[/"Lost, counted in dropped"/]
    D -- no --> E["Split: subdomain / root / suffix"]
    E --> F{"In whitelist.yaml?"}
    F -- yes --> Z["Score 0"]
    F -- no --> G{"Development environment?<br/>dev, test, qa, staging..."}
    G -- yes --> H["Subdomain removed:<br/>only the registered domain is scored"]
    G -- no --> I["Full domain scored"]
    H --> J{"Official brand domain,<br/>or a subdomain of one?"}
    I --> J
    J -- yes --> Z
    J -- no --> R["Sum of the 4 rules<br/>typosquatting + brand in subdomain<br/>+ brand in root + keywords"]
    R --> S{"Score ≥ threshold?<br/>50 by default"}
    Z --> S
    S -- no --> X3[/"Discarded, nothing is stored"/]
    S -- yes --> T([JSON alert: stdout and GET /stream])
```

In the code, each rule repeats the "official domain" check. It is shown once here because the result is the same.

## 2. The four rules

All four run, independently of each other. If one raises an exception, the error is logged and the others continue.

| Rule | Question | Points |
|---|---|---|
| Typosquatting | Is the domain a known variant of an official domain? | 0, 30 or 60 |
| Brand in subdomain | Does a brand appear in the subdomain? | 0 or 40 |
| Brand in root | Is a brand joined to other words by a hyphen? | 0, 20 or 40 |
| Keywords | Is there phishing vocabulary? | 0 to 40 |

Only a strong typosquat (60) raises an alert alone at the default threshold. All other signals must add up.

In the trees below, a **suspect keyword** is a phishing keyword, not counting common hosting labels in the subdomain (`mail`, `webmail`, `admin`, `cpcontacts`, `preview`).

### 2.1 Typosquatting

```mermaid
flowchart TD
    A{"Domain or parent domain in<br/>brands_typosquats.yaml?"}
    A -- no --> P0["0"]
    A -- yes --> B{"Only the TLD differs?<br/>tld_swap"}
    B -- yes --> P30["30"]
    B -- no --> C{"Is the variant<br/>a dictionary word?"}
    C -- yes --> P30
    C -- no --> D{"Official root of<br/>4 characters or fewer?"}
    D -- no --> P60["60"]
    D -- yes --> E{"Technique homoglyph<br/>or prefix_token?"}
    E -- no --> P30
    E -- yes --> F{"Official root under 4 characters<br/>and no suspect keyword?"}
    F -- yes --> P30
    F -- no --> P60
```

### 2.2 Brand in subdomain

```mermaid
flowchart TD
    A{"Is there a subdomain?"}
    A -- no --> P0["0"]
    A -- yes --> B{"Does it contain a brand?"}
    B -- no --> P0
    B -- yes --> C{"Matched brand of<br/>4 characters or more?"}
    C -- yes --> P40["40"]
    C -- no --> D{"Suspect keyword present?"}
    D -- yes --> P40
    D -- no --> P0
```

A brand of 5 characters or more is searched anywhere in the subdomain. Shorter brands and those in `token_only_names` must be a whole word, delimited by `.`, `-` or `_`. If several brands match, the longest one is kept.

### 2.3 Brand in root

```mermaid
flowchart TD
    A{"Does the root contain several<br/>words separated by hyphens?"}
    A -- no --> P0["0"]
    A -- yes --> B{"Does a word, or adjacent words<br/>joined together, form a brand?"}
    B -- yes --> C{"Brand of 4 characters or more,<br/>or suspect keyword present?"}
    C -- yes --> D{"Is the brand also a common word?<br/>generic_names: free, box, line..."}
    D -- yes --> P20["20"]
    D -- no --> P40["40"]
    B -- no --> E{"Does a word imitate a brand?<br/>paypa1, micros0ft"}
    C -- no --> E
    E -- yes --> P40
    E -- no --> P0
```

### 2.4 Keywords

```mermaid
flowchart TD
    A{"Keywords in the subdomain<br/>or the root?"}
    A -- no --> P0["0"]
    A -- yes --> B["10 per plain keyword<br/>20 per multi-word pattern, e.g. secure-login"]
    B --> C["Total capped at 40"]
```

Each distinct keyword counts once. The cap of 40 prevents keywords alone from reaching the default threshold.

## 3. Examples

Scores obtained by running the engine with the default threshold.

| Domain | Details | Score | Alert |
|---|---|---:|:---:|
| `paypa1.com` | typosquatting 60 | 60 | yes |
| `login.paypa1.com` | typosquatting 60 + keyword 10 | 70 | yes |
| `paypal-login.com` | brand in root 40 + keyword 10 | 50 | yes |
| `paypal.login.example.xyz` | brand in subdomain 40 + keyword 10 | 50 | yes |
| `dev.paypal-login.com` | `dev` removed, then 40 + 10 | 50 | yes |
| `axa.login.example.com` | short brand + suspect keyword: 40 + 10 | 50 | yes |
| `mail.axa.example.com` | short brand ignored, keyword 10 | 10 | no |
| `paypal.example.xyz` | brand in subdomain 40 | 40 | no |
| `secure.paypal.net` | TLD swap 30 + keyword 10 | 40 | no |
| `free-login.com` | generic brand 20 + keyword 10 | 30 | no |
| `accord.com` | dictionary word, close to `accor.com`: 30 | 30 | no |
| `paypalsecurelogin.com` | glued brand not detected, pattern 20 | 20 | no |
| `visa.dev.example.com` | subdomain removed | 0 | no |
| `login.paypal.com` | official domain | 0 | no |
| `foo.mcas.ms` | whitelist | 0 | no |

## 4. Points to watch

- **Possible loss**: a domain is lost if the queue is full. An alert is lost for the stream if no client is connected to `/stream`, or for a client that reads too slowly.
- **No memory across certificates**: a domain seen in two certificates is scored twice and can raise two alerts.
- **Glued brand**: `paypalsecurelogin.com` does not alert, because the root rule requires a hyphen.
- **Threshold of 0**: every processed domain is emitted with its score, including whitelisted and official domains, which score 0.

## 5. Where to make changes

| Need | File |
|---|---|
| Never score a domain | `src/data/whitelist.yaml` |
| Declare a brand or an official domain | `src/data/brands_legits_domain.yaml`, then re-run `scripts/generate_typosquats.py` and `scripts/generate_common_words.py` |
| Add a keyword | `src/data/phishing_keywords.yaml` |
| Change the recognized development environments | `src/engine/environment.py` |
| Change the points of a rule | `src/engine/rules_brand.py`, `src/engine/keywords.py`, `src/engine/rules_context.py` |
| Change the threshold | `--threshold`, or `VIGIL_THRESHOLD` with Docker |
