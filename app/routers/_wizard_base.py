"""Shared building blocks for the device-flow wizards (oauth/email/sharepoint/azure_dns).

The four wizard routers all duplicate the same load/save/clear scaffolding
around a session-keyed wizard_state.json file. WizardSession centralises that.
"""
from __future__ import annotations

from typing import Any

from starlette.requests import Request

from app.config import _get_data_dir
from app.wizard_state import (
    clear_state, gc_expired, load_state, new_wizard_id, save_state,
)


class WizardSession:
    """Per-request handle into the encrypted wizard_state store.

    Keys map to a session cookie entry; that key holds the wizard_id. The
    wizard_id maps to data/wizard_state/<id>.json (encrypted, mode 0600,
    TTL bounded — see app/wizard_state.py).
    """

    def __init__(self, request: Request, session_key: str):
        self.request = request
        self.session_key = session_key

    def load(self) -> dict[str, Any]:
        wid = self.request.session.get(self.session_key)
        if wid:
            st = load_state(_get_data_dir(), wid)
            if st is not None:
                return st
        return {}

    def save(self, state: dict[str, Any]) -> None:
        wid = self.request.session.get(self.session_key)
        if not wid:
            wid = new_wizard_id()
            self.request.session[self.session_key] = wid
        save_state(_get_data_dir(), wid, state)

    def clear(self) -> None:
        wid = self.request.session.pop(self.session_key, None)
        if wid:
            clear_state(_get_data_dir(), wid)

    @staticmethod
    def gc() -> None:
        """Best-effort sweep of expired state files."""
        gc_expired(_get_data_dir())
