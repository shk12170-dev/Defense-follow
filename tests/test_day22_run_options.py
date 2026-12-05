"""실행 방법 점검: 컨테이너 실행 옵션(프록시 헤더)과 재인증 시연 스크립트."""
import importlib
import runpy
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DEFENSE_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("DEFENSE_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("DEFENSE_MODE", "on")
    from app import config
    importlib.reload(config)
    from app import audit, response
    audit._last_hash.clear()
    response.reset()
    from scripts import seed
    importlib.reload(seed)
    seed.main(n_customers=500)
    from app import main
    with TestClient(main.app) as c:
        yield c


def require_stepup(username):
    from app import db as dbm
    conn = dbm.connect()
    conn.execute("UPDATE users SET stepup_required=1 WHERE username=?", (username,))
    conn.commit()
    conn.close()


def status_of(username):
    from app import db as dbm
    conn = dbm.connect()
    row = conn.execute("SELECT status, stepup_required FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    return row["status"], row["stepup_required"]


def test_container_start_disables_uvicorn_proxy_headers(client, monkeypatch):
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: seen.update(kw))
    runpy.run_path(str(ROOT / "scripts" / "docker_start.py"))
    assert seen["proxy_headers"] is False


def test_readme_run_commands_disable_uvicorn_proxy_headers():
    lines = [l for l in (ROOT / "README.md").read_text(encoding="utf-8").splitlines() if "uvicorn app.main:app" in l]
    assert lines and all("--no-proxy-headers" in l for l in lines)


def test_stepup_script_passes_with_correct_code(client):
    from scripts import stepup
    require_stepup("agent02")
    assert stepup.run(client, "agent02").json() == {"status": "verified"}
    assert status_of("agent02") == ("active", 0)


def test_stepup_script_wrong_code_locks_account(client):
    from scripts import stepup
    require_stepup("agent05")
    assert stepup.run(client, "agent05", wrong=True).status_code == 403
    assert status_of("agent05")[0] == "locked"
