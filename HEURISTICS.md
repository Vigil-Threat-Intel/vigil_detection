# Heuristics

Active detection rules. To add one, see [ADDING_HEURISTICS.md](ADDING_HEURISTICS.md).

## Model

For a domain `d`, the score is the sum of the points of every rule `r`:

```
S(d) = Σ_r s_r(d)          alert(d) ⇔ S(d) ≥ τ          (τ = 50, --threshold)
```

A whitelisted domain (`whitelist.yaml`) gets `S = 0` before any rule runs.

| Rule | `s_r` | Data |
|---|---|---|
| `check_typosquatting` | 60, or 30 if technique = `tld_swap` | `brands_typosquats.yaml` |
| `check_brand_in_subdomain` | 40 | `brands_legits_domain.yaml` |
| `check_keywords` | min(40, Σ w(k)) | `phishing_keywords.yaml` |
| `check_critical_keyword_in_root` | 20 | `phishing_keywords.yaml` (critical) |
| `check_environment_label` | −15 | regex in `rules_context.py` |
| `check_certificate_authority` | +10, +5 or −10 depending on the issuer tier | `certificate_authorities.yaml` |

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

All rules skip official domains (`D_legit`), as `fqdn` or any parent of `fqdn`.

## `check_typosquatting`

Let `V = ⋃_b ⋃_t T_t(root_b).suffix_b` be the precomputed set of variants of every official domain `b`, over the generation techniques `T_t` (`scripts/generate_typosquats.py`):

`omission`, `repetition`, `transposition`, `replacement`, `insertion`, `homoglyph`, `hyphenation`, `vowel_swap`, `bitsquatting`, `prefix_token`, `dot_insertion`, `tld_swap`.

With `ℓ = (ℓ₁ … ℓₙ)` the labels of `d`:

```
match(d) ⇔ ∃ i < n−1 : ℓᵢ.….ℓₙ ∈ V
```

Lookup is a hash probe per label suffix: `O(n)`, no edit-distance computation at runtime.

## `check_brand_in_subdomain`

Let `K` be the normalized brand keys (lowercase, `[a-z0-9]` only), `J(x)` the string `x` without `.-_`, and `Tok(x)` its tokens split on `.-_`.

```
match(d) ⇔ ∃ k ∈ K :  ( |k| ≥ 5  ∧  k starts J(sub)[i], i a token start )   substring
                    ∨ ( 2 ≤ |k| < 5  ∧  k ∈ Tok(sub) )      whole token
```

A long key must begin where a token begins in `J(sub)`: `pay-pal` matches, `img.mail` (`gmail`) and `sales-team` (`steam`) do not. Short keys require a whole token to bound false positives (`ing` must not match `building`). The longest match gives the brand named in the reason.

## `check_keywords`

Let `W` be the critical keywords (`w = 15`), suspicious keywords (`w = 5`) and patterns (`w = 20`) of `phishing_keywords.yaml`, normalized as above. Text `x = sub.root` (suffix excluded). Matched set:

```
M = { k ∈ W : |k| ≥ 5 ∧ k ⊂ J(x) }  ∪  { k ∈ W : |k| < 5 ∧ k ∈ Tok(x) }
s = min( 40,  Σ_{k∈M} w(k) )
```

- Long keys use one alternation regex sorted by decreasing length. Matches are leftmost, non-overlapping, longest first: `securelogin` counts once (pattern, 20), not `secure` + `login`.
- Cap 40 < τ: keywords never alert alone, they only tip a domain over τ with a brand rule.

## `check_critical_keyword_in_root`

Let `C ⊂ W` be the critical keywords only. Same matching as `check_keywords`, restricted to `x = root`:

```
M = { k ∈ C : |k| ≥ 5 ∧ k ⊂ J(root) }  ∪  { k ∈ C : |k| < 5 ∧ k ∈ Tok(root) }
s = 20 if M ≠ ∅ else 0
```

- Flat bonus, counted once whatever `|M|`, and outside the 40 cap of `check_keywords`: a critical keyword in the root scores 15 there plus 20 here.
- A critical keyword in the registered domain is a stronger signal than in a subdomain, since the attacker chose and paid for it.

## `check_environment_label`

Mitigation. If a subdomain label contains, as a hyphen-delimited token, one of `dev`, `test`, `staging`, `preview`, `uat`, `sandbox`, `poc`, `pocs` or `pr-<n>`, the rule returns −15 (`api-staging`, `pr-123`, `dev` match; `devices` does not).

## `check_certificate_authority`

Let `I = J(issuer)` be the certificate issuer (`O`, else `CN`) lowercased and reduced to `[a-z0-9]` (`Let's Encrypt` → `letsencrypt`). Each pattern `p` of `certificate_authorities.yaml` belongs to a tier with score `s(p)`:

| Tier | `s(p)` | Patterns |
|---|---|---|
| `free_automated` | +10 | `letsencrypt`, `zerossl`, `buypass` |
| `free_hosting` | +5 | `googletrustservices`, `cpanel`, `cloudflare` |
| `organization_validated` | −10 | `digicert`, `globalsign`, `entrust` |

```
s = s(p*)   with p* the longest p such that p ⊂ I,   0 if none
```

- Free ACME CAs issue most of the CT feed, so the weight stays low: the issuer never alerts alone, it tips a domain already suspicious over τ.
- OV/EV CAs validate the requesting organization: −10 mitigation.
- Unlisted issuers (Sectigo, Amazon, Microsoft…) and unknown issuers (`?`) score 0.

## Worked examples

| Domain | Terms | S | Alert |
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
