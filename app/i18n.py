import json
from pathlib import Path

_locale_data: dict[str, str] = {}
_fallback_data: dict[str, str] = {}
_LOCALES_DIR = Path(__file__).parent.parent / "locales"


def load_locale(lang: str) -> None:
    global _locale_data, _fallback_data
    en_path = _LOCALES_DIR / "en.json"
    _fallback_data = json.loads(en_path.read_text(encoding="utf-8")) if en_path.exists() else {}
    lang_path = _LOCALES_DIR / f"{lang}.json"
    _locale_data = json.loads(lang_path.read_text(encoding="utf-8")) if lang_path.exists() else _fallback_data


def t(key: str, **kwargs) -> str:
    # Without this, t() called before any request — the startup renewal, the
    # nightly scheduler job, a CLI or a unit test — finds both dicts empty and
    # returns the key itself, so `step.renew` reaches the run console verbatim.
    # Falling back to English keeps every path readable.
    if not _fallback_data:
        load_locale("en")
    template = _locale_data.get(key) or _fallback_data.get(key) or key
    if kwargs:
        try:
            return template.format(**kwargs)
        except (KeyError, IndexError):
            return template
    return template
