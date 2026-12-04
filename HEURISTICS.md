# Heuristics

Active detection rules. To add one, see [ADDING_HEURISTICS.md](ADDING_HEURISTICS.md).

## Model

For a domain $`d`$, the score is the sum of the points of every rule $`r`$:

```math
S(d) = \sum_{r} s_r(d)
\qquad
\text{alert}(d) \iff S(d) \ge \tau
\qquad
(\tau = 50,\ \texttt{--threshold})
```

A whitelisted domain (`whitelist.yaml`) gets $`S = 0`$ before any rule runs.

| Rule | $`s_r`$ | Data |
|---|---|---|
| `check_typosquatting` | $`60`$, or $`30`$ if technique = `tld_swap` | `brands_typosquats.yaml` |
| `check_brand_in_subdomain` | $`40`$ | `brands_legits_domain.yaml` |
| `check_keywords` | $`\min\left(40, \sum w(k)\right)`$ | `phishing_keywords.yaml` |
| `check_critical_keyword_in_root` | $`20`$ | `phishing_keywords.yaml` (critical) |
| `check_environment_label` | $`-15`$ | regex in `rules_context.py` |
| `check_certificate_authority` | $`+10`$, $`+5`$ or $`-10`$ depending on the issuer tier | `certificate_authorities.yaml` |

Maximum contribution of each rule against the threshold:

```
 0         10        20        30        40   τ=50      60
 ├─────────┴─────────┴─────────┴─────────┴────┼─────────┤
 keywords  ██████████████████████████████████░  (max 40)
 crit_root █████████████████                    (20)
 brand_sub ██████████████████████████████████░  (40)
 tld_swap  ███████████████████████████          (30)
 typosquat ████████████████████████████████████████████ (60)  ← alone ≥ τ
 issuer    ████████                             (max 10)
```

Domain decomposition and the zone each rule reads:

```
   paypal . login . example-secure . xyz
   └─────sub────┘   └───root────┘   └suffix┘
   brand_in_subdomain ──┘
   keywords ────────────┴──────────┘
   crit_root ───────────────────────┘
   typosquatting: every label suffix  fqdn, login.example…, example…, xyz
```

All rules skip official domains $`D_{\text{legit}}`$, as `fqdn` or any parent of `fqdn`.

## `check_typosquatting`

Let $`V`$ be the precomputed set of variants of every official domain $`b`$, over the generation techniques $`T_t`$ (`scripts/generate_typosquats.py`):

```math
V = \bigcup_{b} \bigcup_{t} T_t(\text{root}_b).\text{suffix}_b
```

with $`t \in`$ {`omission`, `repetition`, `transposition`, `replacement`, `insertion`, `homoglyph`, `hyphenation`, `vowel_swap`, `bitsquatting`, `prefix_token`, `dot_insertion`, `tld_swap`}.

With $`\ell = (\ell_1, \dots, \ell_n)`$ the labels of $`d`$:

```math
\text{match}(d) \iff \exists\, i < n-1 : \ell_i.\ell_{i+1}.\dots.\ell_n \in V
```

Lookup is a hash probe per label suffix: $`O(n)`$, no edit-distance computation at runtime.

## `check_brand_in_subdomain`

Let $`K`$ be the normalized brand keys (lowercase, `[a-z0-9]` only), $`J(x)`$ the string $`x`$ without `.-_`, and $`\text{Tok}(x)`$ its tokens split on `.-_`.

```math
\text{match}(d) \iff \exists\, k \in K :
\begin{cases}
|k| \ge 5 \;\land\; k \text{ starts at } J(\text{sub})[i],\ i \text{ a token start} & \text{(substring)} \\
2 \le |k| < 5 \;\land\; k \in \text{Tok}(\text{sub}) & \text{(whole token)}
\end{cases}
```

A long key must begin where a token begins in $`J(\text{sub})`$: `pay-pal` matches, `img.mail` (`gmail`) and `sales-team` (`steam`) do not. Short keys require a whole token to bound false positives (`ing` must not match `building`). The longest match gives the brand named in the reason.

## `check_keywords`

Let $`W`$ be the critical keywords ($`w = 15`$), suspicious keywords ($`w = 5`$) and patterns ($`w = 20`$) of `phishing_keywords.yaml`, normalized as above. Text $`x = \text{sub}.\text{root}`$ (suffix excluded). Matched set:

```math
M = \{\, k \in W : |k| \ge 5 \land k \subset J(x) \,\} \;\cup\; \{\, k \in W : |k| < 5 \land k \in \text{Tok}(x) \,\}
```

```math
s = \min\Big(40,\ \sum_{k \in M} w(k)\Big)
```

- Long keys use one alternation regex sorted by decreasing length. Matches are leftmost, non-overlapping, longest first: `securelogin` counts once (pattern, 20), not `secure` + `login`.
- Cap $`40 < \tau`$: keywords never alert alone, they only tip a domain over $`\tau`$ with a brand rule.

## `check_critical_keyword_in_root`

Let $`C \subset W`$ be the critical keywords only. Same matching as `check_keywords`, restricted to $`x = \text{root}`$:

```math
M_C = \{\, k \in C : |k| \ge 5 \land k \subset J(\text{root}) \,\} \;\cup\; \{\, k \in C : |k| < 5 \land k \in \text{Tok}(\text{root}) \,\}
```

```math
s =
\begin{cases}
20 & \text{if } M_C \neq \emptyset \\
0 & \text{otherwise}
\end{cases}
```

- Flat bonus, counted once whatever $`|M_C|`$, and outside the 40 cap of `check_keywords`: a critical keyword in the root scores 15 there plus 20 here.
- A critical keyword in the registered domain is a stronger signal than in a subdomain, since the attacker chose and paid for it.

## `check_environment_label`

Mitigation. If a subdomain label contains, as a hyphen-delimited token, one of `dev`, `test`, `staging`, `preview`, `uat`, `sandbox`, `poc`, `pocs` or `pr-<n>`, the rule returns $`-15`$ (`api-staging`, `pr-123`, `dev` match; `devices` does not).

## `check_certificate_authority`

Let $`I = J(\text{issuer})`$ be the certificate issuer (`O`, else `CN`) lowercased and reduced to `[a-z0-9]` (`Let's Encrypt` → `letsencrypt`). Each pattern $`p`$ of `certificate_authorities.yaml` belongs to a tier with score $`s(p)`$:

| Tier | $`s(p)`$ | Patterns |
|---|---|---|
| `free_automated` | $`+10`$ | `letsencrypt`, `zerossl`, `buypass` |
| `free_hosting` | $`+5`$ | `googletrustservices`, `cpanel`, `cloudflare` |
| `organization_validated` | $`-10`$ | `digicert`, `globalsign`, `entrust` |

```math
s =
\begin{cases}
s(p^*) & \text{with } p^* = \arg\max_{p \,\subset\, I} |p| \\
0 & \text{if no } p \subset I
\end{cases}
```

- Free ACME CAs issue most of the CT feed, so the weight stays low: the issuer never alerts alone, it tips a domain already suspicious over $`\tau`$.
- OV/EV CAs validate the requesting organization: $`-10`$ mitigation.
- Unlisted issuers (Sectigo, Amazon, Microsoft…) and unknown issuers (`?`) score 0.

## Worked examples

| Domain | Terms | $`S`$ | Alert |
|---|---|---|---|
| `paypa1.com` | typosquat 60 | 60 | yes |
| `paypal.login.example.xyz` | brand_sub 40 + critical keyword 15 | 55 | yes |
| `paypal.login.example.xyz`, Let's Encrypt | brand_sub 40 + critical keyword 15 + issuer 10 | 65 | yes |
| `paypal.login.example.xyz`, DigiCert | brand_sub 40 + critical keyword 15 − issuer 10 | 45 | no |
| `secure-login.example.xyz` | pattern 20 | 20 | no |
| `connexion-banque.xyz` | keywords 15 + 5 + crit_root 20 | 40 | no |
| `paypal-verification.com` | critical keyword 15 + crit_root 20 | 35 | no |
| `mon-espace-client-suivi-colis.xyz` | 20 + 20 + 5 (capped) | 40 | no |

## Planned

Risky TLDs, subdomain depth (`rules_context.py`).
