from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.state import get_engine, RunStep

logger = logging.getLogger(__name__)


class _Step:
    """Handle to a single RunStep row. Also a context manager: normal exit
    marks the step 'ok', an exception marks it 'failed' (and is re-raised)."""

    def __init__(self, recorder: "StepRecorder", step_id: int | None):
        self._recorder = recorder
        self.id = step_id

    def detail(self, text: str) -> None:
        self._recorder._update(self.id, detail=text)

    def ok(self) -> None:
        self._recorder._finish(self.id, "ok")

    def fail(self, detail: str = "") -> None:
        self._recorder._finish(self.id, "failed", detail=detail)

    def skip(self, reason: str = "") -> None:
        self._recorder._finish(self.id, "skipped", detail=reason)

    def __enter__(self) -> "_Step":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if self.id is None:
            return False
        if exc_type is None:
            self._recorder._finish(self.id, "ok")
        else:
            exc_msg = str(exc)
            summary = f"{exc_type.__name__}: {exc_msg}" if exc_msg else exc_type.__name__
            self._recorder._finish(self.id, "failed", detail=summary)
        return False  # never suppress the exception


class StepRecorder:
    """Writes RunStep rows as a run progresses. Each call opens its own short
    DB session, so it is safe from both async code and worker threads and
    keeps no cross-request state in memory."""

    def __init__(self, run_id: int, cert_name: str):
        self.run_id = run_id
        self.cert_name = cert_name

    def step(self, phase: str, label: str, detail: str = "") -> _Step:
        step_id: int | None = None
        try:
            with Session(get_engine()) as db:
                row = RunStep(
                    run_id=self.run_id, cert_name=self.cert_name,
                    phase=phase, label=label, status="running", detail=detail,
                    started_at=datetime.now(timezone.utc),
                )
                db.add(row); db.commit(); db.refresh(row)
                step_id = row.id
        except Exception:  # instrumentation must never break a run
            logger.exception("StepRecorder.step failed (run=%s label=%s)", self.run_id, label)
        return _Step(self, step_id)

    def _update(self, step_id: int | None, *, detail: str) -> None:
        if step_id is None:
            return
        try:
            with Session(get_engine()) as db:
                row = db.get(RunStep, step_id)
                if row:
                    row.detail = detail
                    db.commit()
        except Exception:
            logger.exception("StepRecorder._update failed (step=%s)", step_id)

    def _finish(self, step_id: int | None, status: str, *, detail: str | None = None) -> None:
        if step_id is None:
            return
        try:
            with Session(get_engine()) as db:
                row = db.get(RunStep, step_id)
                if row:
                    row.status = status
                    row.finished_at = datetime.now(timezone.utc)
                    if detail:
                        row.detail = detail
                    db.commit()
        except Exception:
            logger.exception("StepRecorder._finish failed (step=%s)", step_id)


class NullStepRecorder(StepRecorder):
    """No-op recorder used when there is no active run (tests, standalone calls)."""

    def __init__(self):
        super().__init__(0, "")

    def step(self, phase: str, label: str, detail: str = "") -> _Step:
        return _Step(self, None)

    def _update(self, *args, **kwargs) -> None:
        pass

    def _finish(self, *args, **kwargs) -> None:
        pass
