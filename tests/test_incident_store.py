
from incident_store import (
    init_db,
    save_incident,
    get_incidents,
    update_approval
)


def sample_request():
    return {
        "alert_id": "TEST-001",
        "alert_raw": "24 failed login attempts"
    }


def sample_response():
    return {
        "thread_id": "test-thread-001",
        "severity": "High",
        "status": "pending_approval",
        "report": "Possible authentication anomaly"
    }


def test_database_initialization():
    init_db()
    assert get_incidents() == []


def test_incident_storage():
    save_incident(
        sample_request(),
        sample_response()
    )

    incidents = get_incidents()

    assert len(incidents) == 1
    assert incidents[0]["severity"] == "High"
    assert incidents[0]["decision"] == "Pending"


def test_duplicate_incident_prevention():
    save_incident(
        sample_request(),
        sample_response()
    )

    save_incident(
        sample_request(),
        sample_response()
    )

    assert len(get_incidents()) == 1


def test_approval_status_update():
    save_incident(
        sample_request(),
        sample_response()
    )

    update_approval(
        "test-thread-001",
        {"decision": "approved"},
        {
            "status": "completed",
            "report": "Investigation approved"
        }
    )

    incident = get_incidents()[0]

    assert incident["decision"] == "Approved"
    assert incident["status"] == "completed"
    assert incident["report"] == "Investigation approved"
