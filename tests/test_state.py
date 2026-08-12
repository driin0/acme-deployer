import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from app.state import Base, User, RenewalRun, CertificateEvent, SynologyCertId


@pytest.fixture
def db_session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/test.db")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def test_create_user(db_session):
    user = User(username="admin", password_hash="hashed", totp_secret="secret")
    db_session.add(user)
    db_session.commit()
    assert user.id is not None


def test_create_renewal_run(db_session):
    run = RenewalRun(status="running", triggered_by="scheduler")
    db_session.add(run)
    db_session.commit()
    assert run.id is not None


def test_create_cert_event(db_session):
    run = RenewalRun(status="success", triggered_by="api")
    db_session.add(run)
    db_session.commit()
    event = CertificateEvent(run_id=run.id, cert_name="wildcard-example", status="renewed")
    db_session.add(event)
    db_session.commit()
    assert event.id is not None
    assert event.run.id == run.id


def test_synology_cert_id_unique_constraint(db_session):
    from sqlalchemy.exc import IntegrityError
    db_session.add(SynologyCertId(cert_name="cert1", host="nas1", dsm_cert_id="abc"))
    db_session.commit()
    db_session.add(SynologyCertId(cert_name="cert1", host="nas1", dsm_cert_id="xyz"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_create_user_no_totp(db_session):
    user = User(username="nototp", password_hash="hashed")
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    assert user.totp_secret is None
