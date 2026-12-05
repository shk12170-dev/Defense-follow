"""재인증(step-up) 시연용: 로컬 모의 DB의 더미 TOTP 비밀키로 인증 코드를 만들어 /auth/stepup 에 제출한다.

실제 서비스라면 코드는 사용자의 인증 앱에만 있어야 한다. 이 스크립트는 DB 파일을 직접 읽을 수 있는 로컬 시연 전용이다.

사용: python scripts/stepup.py agent02            올바른 코드를 제출해 재인증 통과
      python scripts/stepup.py agent05 --wrong    틀린 코드를 3번 제출해 계정 잠금 재현 (대시보드에서 잠금 해제)
"""
import argparse
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import db as dbm  # noqa: E402
from app.totp import code_for, match_step  # noqa: E402

DEMO_PASSWORD = "Demo#2026pw"  # scripts/seed.py의 더미 비밀번호와 동일


def totp_secret(username):
    conn = dbm.connect()
    try:
        row = conn.execute("SELECT totp_secret FROM users WHERE username=?", (username,)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise SystemExit(f"없는 계정입니다: {username} (먼저 python scripts/seed.py 를 실행했는지 확인하세요)")
    return row["totp_secret"]


def run(client, username, wrong=False):
    """로그인한 뒤 재인증 코드를 제출한다. 마지막 응답을 돌려준다."""
    secret = totp_secret(username)
    r = client.post("/auth/login", json={"username": username, "password": DEMO_PASSWORD})
    if r.status_code != 200:
        print(f"{username} 로그인 실패: HTTP {r.status_code} ({r.json().get('detail')})")
        return r
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
    if wrong:
        code = next(c for c in (f"{n:06d}" for n in range(100)) if match_step(secret, c) is None)
    else:
        code = code_for(secret)
    for attempt in range(1, 4 if wrong else 2):
        r = client.post("/auth/stepup", json={"code": code, "reason": "로컬 시연용 재인증"}, headers=headers)
        body = r.json()
        print(f"{username} 재인증 {attempt}회차 (코드 {code}): HTTP {r.status_code} ({body.get('status') or body.get('detail')})")
        if r.status_code != 401:
            break
    if r.status_code == 200 and r.json().get("status") == "not_required":
        print("이 계정은 지금 재인증 대상이 아닙니다. 먼저 python scripts/attack_sim.py 를 실행하세요.")
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("username")
    ap.add_argument("--wrong", action="store_true", help="틀린 코드를 3번 제출해 계정 잠금을 재현")
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    args = ap.parse_args()
    with httpx.Client(base_url=args.base, timeout=30) as client:
        run(client, args.username, args.wrong)


if __name__ == "__main__":
    main()
