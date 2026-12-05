"""Render the three role pages from trusted, deployment-owned HTML fragments."""

from pathlib import Path
from string import Template
from languages import message, translate_markup
from hostnames import ORIGINS

HERE = Path(__file__).resolve().parent
PAGES = HERE / "pages"
LAYOUT = Template((PAGES / "layout.html").read_text())
HERO = (PAGES / "hero.html").read_text()
CONTENT = {k: Template((PAGES / f"{k}.html").read_text()) for k in ORIGINS}
from deployment import banner_images

IMAGES = banner_images()
PUBLIC_IMAGES = frozenset(IMAGES.values())


GATE = (PAGES / "gate.html").read_text()


def workspace(role, lang):
    return translate_markup(CONTENT[role].substitute({**ORIGINS, **IMAGES}), lang)


def render(role, lang, *, ticket="", document=""):
    ctx = {**ORIGINS, **IMAGES}
    current = {f"nav_{r}": ' aria-current="page"' if role == r else "" for r in ORIGINS}
    title = message({"home": "projectTitle", "a": "detect", "b": "results"}[role], lang)
    art = (
        (
            f'<picture aria-hidden="true"><source media="(max-width: 600px)" srcset="{IMAGES["small_pond"]}">'
            f'<img src="{IMAGES["pond"]}" alt="" width="1600" height="600" fetchpriority="high"></picture>'
        )
        if role == "home" and IMAGES
        else ""
    )
    html = LAYOUT.substitute(
        **ctx,
        **current,
        role=role,
        title=title,
        handoff=(f'<meta name="project-join" content="{ticket}">' if ticket else ""),
        document_tag=(
            f'<meta name="project-document" content="{document}">' if document else ""
        ),
        lang=lang,
        header_class="home-banner" if role == "home" else "task-header",
        art=art,
        art_mode="image" if art else "plain",
        hero=HERO if role == "home" else "",
        en_selected=str(lang == "en").lower(),
        ko_selected=str(lang == "ko").lower(),
        content=CONTENT[role].substitute(ctx) if role == "home" else GATE,
    )
    return translate_markup(html, lang)
