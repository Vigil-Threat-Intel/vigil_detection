"""Generate the README banner (light and dark SVG) from domains scored by the engine.

Usage: python scripts/generate_banner.py
"""

import re
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.core.queue_manager import CertEvent
from src.engine.scorer import Scorer

OUTPUT_DIR = ROOT / "doc" / "assets"
DOMAINS = {
    "secure-login.paypa1.com": "paypa1.com",
    "login-klarna.net": "login-klarna",
    "m8icrosoft.com": "m8icrosoft.com",
    "paypal.login.example.xyz": "paypal.login",
    "cloudfl4re.com": "cloudfl4re.com",
    "facebook-reset-password.ph": "facebook-reset-password",
    "login.paypa1-secure.xyz": "paypa1-secure",
    "support-wetransfer.com": "support-wetransfer",
}
THEMES = {
    "light": {
        "paper": "#eef1ee", "sheet": "#f9faf8", "ink": "#17231f", "soft": "#56645e",
        "line": "#cdd5d0", "mark": "#ffd166", "marked": "#17231f",
    },
    "dark": {
        "paper": "#17231f", "sheet": "#1f2e29", "ink": "#f9faf8", "soft": "#b4c2bb",
        "line": "#3a4d45", "mark": "#ffd166", "marked": "#17231f",
    },
}
HEADLINE = ("Phishing sites", "need a certificate.", "Vigil sees it issued.")
WIDTH, HEIGHT = 900, 290
PANEL_X, PANEL_Y, PANEL_WIDTH = 400, 30, 470
HEADER, ROW, VISIBLE = 38, 48, 4
CHAR = 7.8
SECONDS_PER_ROW = 2.2


def explain(reasons):
    """Shorten the engine reasons to one line."""
    first = reasons[0]
    match = re.match(r"typosquatting of (\S+) \((\w+)\)", first)
    if match:
        return f"Typosquat of {match[1]} ({match[2].replace('_', ' ')})"
    match = re.match(r"look-alike of (\S+)", first)
    if match:
        return f"Look-alike of {match[1]} in root"
    match = re.match(r"brand '(.+?)' in (\w+)", first)
    return f"{match[1]} in {match[2]} + phishing keywords"


def defang(text):
    """Bracket the last dot so the domain is never a link."""
    return "[.]".join(text.rsplit(".", 1))


def row(index, domain, marked, result):
    """Draw one alert."""
    y = index * ROW
    start = domain.index(marked)
    includes_last_dot = domain.rindex(".") < start + len(marked)
    before = domain[:start]
    middle = defang(marked) if includes_last_dot else marked
    after = "" if includes_last_dot else defang(domain[start + len(marked):])
    x = 16
    parts = [f'<path class="rule" d="M0 {y + ROW - .5}H{PANEL_WIDTH}"/>']
    for text, highlighted in ((before, False), (middle, True), (after, False)):
        if not text:
            continue
        width = len(text) * CHAR
        if highlighted:
            parts.append(f'<rect class="mark" x="{x:.1f}" y="{y + 8}" width="{width:.1f}" height="17"/>')
        style = "mono marked" if highlighted else "mono"
        parts.append(
            f'<text class="{style}" x="{x:.1f}" y="{y + 21}" textLength="{width:.1f}">{escape(text)}</text>'
        )
        x += width
    parts.append(f'<text class="small" x="16" y="{y + 39}">{escape(explain(result.reasons))}</text>')
    parts.append(f'<text class="score" x="{PANEL_WIDTH - 16}" y="{y + 29}">{result.score}</text>')
    return "".join(parts)


def keyframes(count):
    """Move the list down one row at a time, with a rest on each row."""
    steps = []
    for i in range(count):
        offset = -(count - i) * ROW
        steps.append(f"{i / count:.2%},{(i + .8) / count:.2%}{{transform:translateY({offset}px)}}")
    return "".join(steps) + "to{transform:translateY(0)}"


def banner(theme, results):
    """Build the SVG document of one theme."""
    count = len(results)
    items = list(DOMAINS.items())
    rows = "".join(
        row(i, *items[i % count], results[i % count]) for i in range(count + VISIBLE)
    )
    headline = "".join(
        f'<text class="headline" x="32" y="{118 + i * 38}">{line}</text>' for i, line in enumerate(HEADLINE)
    )
    panel_height = HEADER + ROW * VISIBLE
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-labelledby="title">
<title id="title">Phishing sites need a certificate. Vigil sees it issued.</title>
<style>
text{{font-family:"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif;fill:{theme['ink']}}}
.headline{{font-size:31px;font-weight:700;letter-spacing:-.5px}}
.small{{font-size:12px;fill:{theme['soft']}}}
.mono{{font:13px ui-monospace,"SF Mono",Menlo,Consolas,"DejaVu Sans Mono",monospace}}
.marked{{fill:{theme['marked']}}}
.mark{{fill:{theme['mark']}}}
.score{{font-size:16px;font-weight:700;text-anchor:end}}
.rule{{stroke:{theme['line']}}}
.feed{{animation:feed {count * SECONDS_PER_ROW:.1f}s ease-in-out infinite}}
@keyframes feed{{{keyframes(count)}}}
@media (prefers-reduced-motion:reduce){{.feed{{animation:none}}}}
</style>
<clipPath id="window"><rect width="{PANEL_WIDTH}" height="{ROW * VISIBLE - 1}"/></clipPath>
<rect width="{WIDTH}" height="{HEIGHT}" rx="10" fill="{theme['paper']}"/>
{headline}
<g transform="translate({PANEL_X} {PANEL_Y})">
<rect width="{PANEL_WIDTH}" height="{panel_height}" rx="6" fill="{theme['sheet']}" stroke="{theme['line']}"/>
<text class="small" x="16" y="24">Example domains, scored by Vigil</text>
<text class="small" x="{PANEL_WIDTH - 16}" y="24" text-anchor="end">Alert at 50</text>
<path class="rule" d="M0 {HEADER - .5}H{PANEL_WIDTH}"/>
<g transform="translate(0 {HEADER})"><g clip-path="url(#window)"><g class="feed">{rows}</g></g></g>
</g>
</svg>
"""


def main():
    """Score the domains and write one banner per theme."""
    scorer = Scorer()
    results = [
        scorer.evaluate(CertEvent(domain=domain, issuer="", serial="", is_precert=False))
        for domain in DOMAINS
    ]
    quiet = [r.event.domain for r in results if not scorer.is_suspicious(r)]
    if quiet:
        sys.exit(f"no alert for: {', '.join(quiet)}")
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    for name, theme in THEMES.items():
        (OUTPUT_DIR / f"banner-{name}.svg").write_text(banner(theme, results), encoding="utf-8")


if __name__ == "__main__":
    main()
