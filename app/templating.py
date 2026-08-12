"""Jinja2Templates wrapper that registers project-wide globals (csrf, etc.)."""
from fastapi.templating import Jinja2Templates as _BaseTemplates

from app.csrf import csrf_input_jinja, csrf_token_jinja


class Jinja2Templates(_BaseTemplates):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.env.globals["csrf_input"] = csrf_input_jinja
        self.env.globals["csrf_token"] = csrf_token_jinja
