


# Isolate incident databases during automated tests
import pytest
import incident_store


@pytest.fixture(autouse=True)
def isolated_incident_database(tmp_path, monkeypatch):
    monkeypatch.setattr(
        incident_store,
        "DB_PATH",
        tmp_path / "test_incidents.db"
    )
