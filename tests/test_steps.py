import pytest
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.state import get_engine, create_tables, RenewalRun, RunStep
from app.steps import StepRecorder, NullStepRecorder


def test_runstep_table_persists_rows(tmp_data_dir):
    create_tables()
    with Session(get_engine()) as db:
        run = RenewalRun(status="running", triggered_by="test")
        db.add(run); db.commit(); db.refresh(run)
        step = RunStep(run_id=run.id, cert_name="*.example.com",
                       phase="renew", label="Rinnovo", status="running",
                       started_at=datetime.now(timezone.utc))
        db.add(step); db.commit(); db.refresh(step)
        assert step.id is not None
        got = db.query(RunStep).filter(RunStep.run_id == run.id).one()
        assert got.label == "Rinnovo"
        assert got.status == "running"
        assert got.finished_at is None


def _run_id(triggered_by="test") -> int:
    create_tables()
    with Session(get_engine()) as db:
        run = RenewalRun(status="running", triggered_by=triggered_by)
        db.add(run); db.commit(); db.refresh(run)
        return run.id


def _steps(run_id):
    with Session(get_engine()) as db:
        return db.query(RunStep).filter(RunStep.run_id == run_id).order_by(RunStep.id).all()


def test_step_context_manager_marks_ok(tmp_data_dir):
    rid = _run_id()
    rec = StepRecorder(rid, "*.example.com")
    with rec.step("renew", "Rinnovo", detail="DNS-01 ionos"):
        pass
    s = _steps(rid)
    assert len(s) == 1
    assert s[0].status == "ok"
    assert s[0].detail == "DNS-01 ionos"
    assert s[0].finished_at is not None


def test_step_context_manager_marks_failed_and_reraises(tmp_data_dir):
    rid = _run_id()
    rec = StepRecorder(rid, "*.example.com")
    with pytest.raises(ValueError):
        with rec.step("deploy", "import"):
            raise ValueError("boom")
    s = _steps(rid)
    assert s[0].status == "failed"
    assert "ValueError: boom" in s[0].detail


def test_step_detail_and_explicit_ok_fail_skip(tmp_data_dir):
    rid = _run_id()
    rec = StepRecorder(rid, "c")
    st = rec.step("deploy", "megait: import")
    st.detail("attesa restart nginx…")
    st.ok()
    st2 = rec.step("renew", "Rinnovo"); st2.fail("lego exit=1")
    st3 = rec.step("renew", "Rinnovo"); st3.skip("scade il 2026-10-20")
    s = _steps(rid)
    assert s[0].detail == "attesa restart nginx…" and s[0].status == "ok"
    assert s[1].status == "failed" and s[1].detail == "lego exit=1"
    assert s[2].status == "skipped" and s[2].detail == "scade il 2026-10-20"


def test_null_recorder_is_noop(tmp_data_dir):
    rid = _run_id()
    rec = NullStepRecorder()
    with rec.step("renew", "x") as st:
        st.detail("y")
    assert _steps(rid) == []


def test_step_swallows_db_write_failure(tmp_data_dir, monkeypatch):
    rid = _run_id()
    def _boom(*a, **k):
        raise RuntimeError("db down")
    # get_engine raising must not propagate out of step()/_finish()
    monkeypatch.setattr("app.steps.get_engine", _boom)
    rec = StepRecorder(rid, "c")
    st = rec.step("renew", "x")          # must not raise
    assert st.id is None
    with rec.step("deploy", "y") as s:   # context manager must not raise
        s.detail("z")
    # nothing was persisted (writes were swallowed); _steps() uses real get_engine
    # from app.state so it works even with monkeypatch in place
    assert _steps(rid) == []
