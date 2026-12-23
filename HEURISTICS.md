# Heuristics

Active detection rules. To add one, see [ADDING_HEURISTICS.md](ADDING_HEURISTICS.md).

## Model

For a domain `d`, the score is the sum of the points of every rule `r`:

```
S(d) = Σ_r s_r(d)          alert(d) ⇔ S(d) ≥ τ          (τ = 50, --threshold)
```

A whitelisted domain (`whitelist.yaml`) gets `S = 0` before any rule runs.

If a whole token of the subdomain or root names a development environment (`dev`, `test`, `qa`, `uat`, `staging`, `preprod`..., see `environment.py`), the subdomain is dropped before the rules run: only the registered domain is scored. `visa.dev.example.com` no longer alerts, `dev.paypal-login.com` still does.

| Rule | `s_r` | Data |
|---|---|---|
| `check_typosquatting` | 60, or 30 if weak (see below) | `brands_typosquats.yaml`, `common_word_labels.yaml` |
| `check_brand_in_subdomain` | 40 | `brands_legits_domain.yaml` |
| `check_brand_in_root` | 40, or 20 if the brand is a common word | `brands_legits_domain.yaml`, `brands_typosquats.yaml` |
| `check_keywords` | min(40, Σ w(k)) | `phishing_keywords.yaml` |

Maximum contribution of each rule against the threshold:

```
 0         10        20        30        40   τ=50      60
 ├─────────┴─────────┴─────────┴─────────┴────┼─────────┤
 keywords  ██████████████████████████████████░  (max 40)
 brand_sub ██████████████████████████████████░  (40)
 brand_root██████████████████████████████████░  (40)
 tld_swap  ███████████████████████████          (30)
 typosquat ████████████████████████████████████████████ (60)  ← alone ≥ τ
```

Domain decomposition and the zone each rule reads:

```
   paypal . login . example-secure . xyz
   └─────sub────┘   └───root────┘   └suffix┘
   brand_in_subdomain ──┘
   brand_in_root ─────────────┘
   keywords ────────────┴──────────┘
   typosquatting: every label suffix  fqdn, login.example…, example…, xyz
```

All rules skip official domains (`D_legit`), as `fqdn` or any parent of `fqdn`.

Brand names shorter than 4 characters (`ING`, `UPS`, `EE`) need a suspect keyword: without one, the two `check_brand_*` rules ignore them and a typosquat of their domain scores 30 at most. Subdomain labels set by hosting panels and tooling (`mail`, `webmail`, `cpcontacts`, `admin`, `preview`, see `HOSTING_LABELS` in `keywords.py`) are not suspect: `mail.axa.example.com` no longer alerts, `axa-mail.com` and `axa.login.example.com` still do.

## `check_typosquatting`

Let `V = ⋃_b ⋃_t T_t(root_b).suffix_b` be the precomputed set of variants of every official domain `b`, over the generation techniques `T_t` (`scripts/generate_typosquats.py`):

`omission`, `repetition`, `transposition`, `replacement`, `insertion`, `homoglyph`, `hyphenation`, `vowel_swap`, `bitsquatting`, `prefix_token`, `dot_insertion`, `tld_swap`.

With `ℓ = (ℓ₁ … ℓₙ)` the labels of `d`:

```
match(d) ⇔ ∃ i < n−1 : ℓᵢ.….ℓₙ ∈ V
```

Lookup is a hash probe per label suffix: `O(n)`, no edit-distance computation at runtime.

The score drops from 60 to 30, so the match no longer alerts alone, in three cases:

- technique = `tld_swap`;
- the registered label of the variant is a dictionary word (`accord.com` for `accor.com`), listed in `common_word_labels.yaml`;
- the official root has 4 characters or fewer (`air.com` for `aig.com`), unless the technique is `homoglyph` or `prefix_token`.

After regenerating the variants, run `python scripts/generate_common_words.py [wordlist ...]` to refresh the word list.

## `check_brand_in_subdomain`

Let `K` be the normalized brand names and `aliases` (lowercase, accents stripped, `[a-z0-9]` only), `J(x)` the string `x` without `.-_`, and `Tok(x)` its tokens split on `.-_`.

```
match(d) ⇔ ∃ k ∈ K :  ( |k| ≥ 5  ∧  k ⊂ sub )             substring
                    ∨ ( 2 ≤ |k| < 5  ∧  k ∈ Tok(sub) )      whole token
```

Short keys require a whole token to bound false positives (`ing` must not match `building`), and so do the names listed in `token_only_names` (`ameli` must not match `amelie`). The longest match gives the brand named in the reason.

The substring never crosses a separator, so `img.mail` is not Gmail. Only the word breaks of the brand name itself may hold one: `credit-agricole` matches Crédit Agricole. Names in `token_only_names`, such as `gmail`, must be a whole token.

## `check_brand_in_root`

Let `t₁ … tₙ` be the tokens of `root` split on `-`, and `A` the joins of adjacent tokens, except the join of all of them.

```
match(d) ⇔ n ≥ 2 ∧ ( ∃ a ∈ A : a ∈ K,  or  ∃ i : tᵢ ∈ H )
```

- `H` holds the typosquat labels made with a homoglyph or a new digit (`paypa1`, `micros0ft`), for official roots of 5 characters or more. Other techniques yield too many dictionary words.
- Names listed in `generic_names` (`free`, `box`, `line`…) score 20 instead of 40.
- A root equal to the brand (`paypal.xyz`) is left to `check_typosquatting`. A glued root (`paypalsecurelogin.com`) does not match.

## `check_keywords`

Let `W` be the keywords (`w = 10`) and patterns (`w = 20`) of `phishing_keywords.yaml`, normalized as above. Text `x = sub.root` (suffix excluded). Matched set:

```
M = { k ∈ W : |k| ≥ 5 ∧ k ⊂ J(x) }  ∪  { k ∈ W : |k| < 5 ∧ k ∈ Tok(x) }
s = min( 40,  Σ_{k∈M} w(k) )
```

- Long keys use one alternation regex sorted by decreasing length. Matches are leftmost, non-overlapping, longest first: `securelogin` counts once (pattern, 20), not `secure` + `login`.
- Cap 40 < τ: keywords never alert alone, they only tip a domain over τ with a brand rule.

## Worked examples

| Domain | Terms | S | Alert |
|---|---|---|---|
| `paypa1.com` | typosquat 60 | 60 | yes |
| `paypal.login.example.xyz` | brand_sub 40 + keyword 10 | 50 | yes |
| `paypal-login.com` | brand_root 40 + keyword 10 | 50 | yes |
| `secure-login.example.xyz` | pattern 20 | 20 | no |
| `mon-espace-client-suivi-colis.xyz` | 20 + 10 + 10 | 40 | no |

## Planned

Risky TLDs, certificate authority, subdomain depth (`rules_context.py`).
