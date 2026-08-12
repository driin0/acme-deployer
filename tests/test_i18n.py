import pytest
from app.i18n import t, load_locale


def test_t_returns_english_key(tmp_data_dir):
    load_locale("en")
    assert t("health.status_ok") == "OK"


def test_t_falls_back_to_key_for_missing(tmp_data_dir):
    load_locale("it")
    result = t("__nonexistent_key__")
    assert result == "__nonexistent_key__"


def test_t_returns_italian(tmp_data_dir):
    load_locale("it")
    assert t("nav.dashboard") == "Dashboard"


def test_t_returns_italian_translation(tmp_data_dir):
    load_locale("it")
    assert t("nav.certificates") == "Certificati"
