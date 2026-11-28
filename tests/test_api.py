import pytest
from fastapi.testclient import TestClient

from cosigner.api import create_app
from cosigner.audit import AuditLog
from cosigner.auth import OwnerAuthenticator
from cosigner.approvals import ApprovalService
from cosigner.ledger import PayeeAccount, PayeeDefinition, TrustedPayeeLedger
from cosigner.state.database import connect, initialize


@pytest.fixture
def api_env(tmp_path):
    path = tmp_path / "api.sqlite3"
    key = tmp_path / "audit.key"
    conn = connect(path)
    initialize(conn)
    audit = AuditLog(conn, key_path=key)
    credential = OwnerAuthenticator(conn, audit).create_initial_owner("Test Owner")
    stamp = "2026-11-28T00:00:00Z"
    conn.execute("INSERT INTO items(id,source_sha256,source_name,state,received_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        ("item-1", "b" * 64, "invoice.eml", "APPROVAL_REQUIRED", stamp, stamp, stamp))
    conn.execute("INSERT INTO bills(id,item_id,payee_id,amount_minor,currency,due_date,user_timezone,status,ledger_version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        ("bill-1", "item-1", None, 125050, "INR", "2026-12-15", "Asia/Kolkata", "REVIEW_REQUIRED", None, stamp, stamp))
    conn.close()
    app = create_app(path, audit_key_path=key)
    with TestClient(app) as client:
        yield client, credential.token


def test_api_authenticates_actual_bill_records_and_health(api_env):
    client, token = api_env
    assert client.get("/api/health").status_code == 200
    unauthenticated = client.get("/api/bills")
    assert unauthenticated.status_code == 401
    assert unauthenticated.json()["error"]["code"] == "unauthorized"
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/me", headers=headers).json()["name"] == "Test Owner"
    result = client.get("/api/bills?limit=1", headers=headers)
    assert result.status_code == 200
    assert result.json()["total"] == 1
    assert result.json()["items"][0]["amount_minor"] == 125050
    assert result.json()["items"][0]["amount"] == "1250.50"
    assert client.get("/api/dashboard", headers=headers).json()["new_bills"] == 1
    calendar = client.get("/api/calendar/status", headers=headers)
    assert calendar.status_code == 200
    assert calendar.json()["status"] == "LOCAL_ICS"


def test_api_owner_mutations_and_explicit_unavailable_features(api_env):
    client, token = api_env
    headers = {"Authorization": f"Bearer {token}"}
    payload = {"name": "Northstar Utilities", "known_domains": ["northstar.example"], "account_reference": "44-8831",
               "expected_min_minor": 100, "expected_max_minor": 200000, "currency": "INR"}
    created = client.post("/api/payees", json=payload, headers=headers)
    assert created.status_code == 201
    payee = created.json()
    assert payee["name"] == "Northstar Utilities"
    assert client.put(f"/api/payees/{payee['id']}", json={**payload, "expected_version": 1}, headers=headers).status_code == 200
    assert client.get("/api/payees", headers=headers).json()["total"] == 1
    sync = client.post("/api/calendar/sync", headers=headers)
    assert sync.status_code == 501
    start = client.post("/api/agent/start", headers=headers)
    assert start.status_code == 501
    stop = client.post("/api/agent/stop", headers=headers)
    assert stop.status_code == 200
    assert stop.json()["agent_state"] == "HALTED"


def test_openapi_is_available_and_describes_authenticated_routes(api_env):
    client, _ = api_env
    schema = client.get("/openapi.json").json()
    assert "/api/bills" in schema["paths"]
    assert "/api/payments/reconciliation" in schema["paths"]
    assert "/api/dashboard" in schema["paths"]
    assert "/api/calendar/status" in schema["paths"]
    assert "/api/approvals/{approval_id}/execute" in schema["paths"]
    assert "HTTPBearer" in schema.get("components", {}).get("securitySchemes", {})
    assert schema["paths"]["/api/bills"]["get"]["security"]


def test_approval_endpoint_consumes_token_but_does_not_execute_payment(tmp_path):
    path, key = tmp_path / "approval.sqlite3", tmp_path / "audit.key"
    conn = connect(path)
    initialize(conn)
    audit = AuditLog(conn, key_path=key)
    credential = OwnerAuthenticator(conn, audit).create_initial_owner()
    TrustedPayeeLedger(conn, audit).import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Utilities", known_domains=["northstar.example"],
        accounts=[PayeeAccount(reference="44-8831")],
    ))
    stamp = "2026-11-28T00:00:00Z"
    conn.execute("INSERT INTO items(id,source_sha256,source_name,state,received_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        ("item-a", "c" * 64, "invoice.eml", "APPROVAL_REQUIRED", stamp, stamp, stamp))
    conn.execute("INSERT INTO bills(id,item_id,payee_id,amount_minor,currency,status,ledger_version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
        ("bill-a", "item-a", "northstar", 1000, "INR", "APPROVAL_REQUIRED", 1, stamp, stamp))
    grant = ApprovalService(conn, audit).create("bill-a", credential.token)
    conn.close()

    with TestClient(create_app(path, audit_key_path=key)) as client:
        response = client.post(f"/api/approvals/{grant.approval_id}/approve", headers={"Authorization": f"Bearer {credential.token}"})
        assert response.status_code == 200
        assert response.json()["payment_executed"] is False
        assert client.get("/api/payments", headers={"Authorization": f"Bearer {credential.token}"}).json()["total"] == 0
    check = connect(path)
    try:
        assert check.execute("SELECT status FROM bills WHERE id='bill-a'").fetchone()[0] == "APPROVED"
    finally:
        check.close()


def test_rejected_approval_is_invalidated_and_moves_bill_to_review(tmp_path):
    path, key = tmp_path / "reject.sqlite3", tmp_path / "audit.key"
    conn = connect(path)
    initialize(conn)
    audit = AuditLog(conn, key_path=key)
    credential = OwnerAuthenticator(conn, audit).create_initial_owner()
    TrustedPayeeLedger(conn, audit).import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Utilities", known_domains=["northstar.example"],
        accounts=[PayeeAccount(reference="44-8831")],
    ))
    stamp = "2026-11-28T00:00:00Z"
    conn.execute("INSERT INTO items(id,source_sha256,source_name,state,received_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        ("item-r", "d" * 64, "invoice.eml", "APPROVAL_REQUIRED", stamp, stamp, stamp))
    conn.execute("INSERT INTO bills(id,item_id,payee_id,amount_minor,currency,status,ledger_version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
        ("bill-r", "item-r", "northstar", 1000, "INR", "APPROVAL_REQUIRED", 1, stamp, stamp))
    grant = ApprovalService(conn, audit).create("bill-r", credential.token)
    conn.close()

    headers = {"Authorization": f"Bearer {credential.token}"}
    with TestClient(create_app(path, audit_key_path=key)) as client:
        rejected = client.post(f"/api/approvals/{grant.approval_id}/reject", headers=headers)
        assert rejected.status_code == 200
        assert rejected.json()["status"] == "REVIEW_REQUIRED"
        approval = client.get("/api/approvals", headers=headers).json()["items"][0]
        assert approval["status"] == "REJECTED"
        assert approval["invalidation_reason"] == "owner_rejected"
        assert client.post(f"/api/approvals/{grant.approval_id}/approve", headers=headers).status_code == 409
        assert client.post(f"/api/approvals/{grant.approval_id}/execute", headers=headers).status_code == 409
        assert client.get("/api/payments", headers=headers).json()["total"] == 0
        assert client.get("/api/audit/verify", headers=headers).json()["valid"] is True
