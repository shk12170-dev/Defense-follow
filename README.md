# Defense-follow: 내부자 정보유출 방어 모의 시스템

[![tests](https://github.com/shk12170-dev/Defense-follow/actions/workflows/tests.yml/badge.svg)](https://github.com/shk12170-dev/Defense-follow/actions/workflows/tests.yml)

**문제:** 쿠팡(2025.11, 내부 접근통제 미흡)과 롯데카드(2025.8, 탐지 지연) 개인정보 유출 사고처럼, 계정과 권한을 통해 빠져나가는 데이터를 어떻게 막고 얼마나 막을 수 있는가?

**만든 것:** 고객정보 서비스(FastAPI + SQLite)에 탐지 규칙 15개, 단계적 대응(경고·재인증·잠금·반출 차단), 하드 쿼터를 붙이고, 방어 효과와 오탐을 측정했습니다.

> 모든 데이터는 무작위 더미이며 로컬 실행 전용입니다. 공격 시뮬레이터는 정상 API를 정상 계정으로 호출해 유출 행동만 재현합니다.

```
[공격 시뮬레이터] -> [FastAPI 고객정보 서비스] -> [감사 로그(해시 체인)] -> [탐지 엔진 R1~R15] -> [대응] -> [대시보드]
                       JWT·권한·마스킹·하드 쿼터
```

## 핵심 결과 (합성 로그·단일 PC 기준)
| 지표 | 방어 OFF | 방어 ON |
|---|---|---|
| 상담원 대량 조회로 확보한 건수 | 805건 | **200건**에서 차단 |
| 조회 후 반출된 건수 | 5,250건 | **200건** (내보내기는 실행 전에 거부) |
| 분당 10건 저속 공격 8시간 유출 | 4,800건 (탐지 못함) | **2,000건**에서 차단 |

**못 막는 것:** 한도 안에서 천천히 빼가는 공격, 인증 코드(TOTP)를 가진 내부자의 재인증 통과, 경보 전에 나가는 첫 요청들. 표준 쿼터 프로필은 정상 업무에도 오탐(상담원-일의 5.3%)이 있습니다.

## 시연
대시보드 로그인 → 공격 시뮬레이션(대량 조회는 재인증 요구, 반출은 사전 차단) → 상담원 재인증 후 업무 재개:

![시연](docs/screenshots/demo.gif)

**개발 방식:** AI 코딩 도구(Claude Code)를 활용해 개발했으며, 커밋 이력에 공동 작성 표시가 남아 있습니다.

## 더 보기
- [상세 설명](docs/상세설명.md): 탐지 규칙 15개, Sigma, API, 설계 포인트, 폴더 구조, 한계
- [사고 분석·대응 보고서](docs/사고분석-대응보고서.md) · [PDF](docs/사고분석-대응보고서.pdf) · [비교 측정 결과](docs/benchmark.md) · [대응 플레이북](docs/대응플레이북.md)

## 빠른 시작 (Windows PowerShell, Python 3.12)
```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python scripts\seed.py                      # 더미 데이터 생성
.venv\Scripts\python -m uvicorn app.main:app --port 8000 --no-proxy-headers   # 서버 실행
```
- `--no-proxy-headers`는 uvicorn이 로컬에서 온 `X-Forwarded-For`를 알아서 믿는 기본 동작을 끕니다. 이 헤더를 믿을지는 `DEFENSE_TRUSTED_PROXY` 설정 하나로만 정합니다.
- 대시보드: http://127.0.0.1:8000/dashboard (`admin01` 또는 `admin02`로 로그인)
- API 문서: http://127.0.0.1:8000/docs
- 비교 보고서: http://127.0.0.1:8000/report
- 테스트 계정: `agent01`~`agent05`, `admin01`, `admin02`, `dba01` (비밀번호는 `scripts/seed.py`의 `DEMO_PASSWORD`, 로컬 전용 더미 값)

## 시연 순서
1. 시나리오 7개를 모두 재현하려면 서버를 프록시 신뢰 모드로 띄웁니다. 시나리오 5·6은 `X-Forwarded-For`로 여러 IP를 흉내 내기 때문입니다(로컬 시연 전용: 이 모드에서는 누구나 IP를 위조할 수 있습니다).
   ```powershell
   $env:DEFENSE_TRUSTED_PROXY="on"; .venv\Scripts\python -m uvicorn app.main:app --port 8000 --no-proxy-headers
   ```
2. 대시보드에 `admin02`로 로그인합니다. 새로 시드한 직후라면 경보와 잠긴 계정이 없습니다.
3. 다른 터미널에서 공격을 실행합니다.
   ```powershell
   .venv\Scripts\python scripts\attack_sim.py
   ```
   시나리오 7개를 순서대로 실행합니다(1 대량 조회 / 2 새벽 접근 / 3 퇴사자 계정 / 4 대량 조회 후 반출 / 5 분산 IP 스프레이 / 6 토큰 탈취 / 7 원문 조회 반복). `--only 6 7`처럼 골라 실행할 수 있습니다.
4. 대시보드가 3초 안에 갱신됩니다. 기본 설정에서 볼 수 있는 결과는 다음과 같습니다.

   | 시나리오 | 결과 |
   |---|---|
   | 1 대량 조회 | 200건에서 하드 쿼터 차단(429), 경보 R9. R1 기준(300건)에 닿기 전에 막힙니다 |
   | 2 새벽 접근 | 서버를 거치지 않고 탐지 엔진에 재생하므로 터미널에만 R2가 나옵니다 |
   | 3 퇴사자 계정 | 로그인 거부(403), 경보 R3 |
   | 4 조회 후 반출 | 내보내기 사전 차단(403), 경보 R7 |
   | 5 · 6 · 7 | `agent05` · `agent02` · `admin01`이 재인증 대기(428), 경보 R13 · R14 · R15 |

   이 실행만으로는 계정이 잠기지 않습니다. 대부분은 쿼터·사전 차단·재인증에서 멈춥니다.
5. 재인증과 계정 잠금을 직접 해 봅니다. 실제 서비스라면 인증 코드는 사용자의 인증 앱에만 있지만, 시연에서는 로컬 DB의 더미 비밀키로 코드를 만듭니다.
   ```powershell
   .venv\Scripts\python scripts\stepup.py agent02
   ```
   ```powershell
   .venv\Scripts\python scripts\stepup.py agent05 --wrong
   ```
   첫 명령은 재인증을 통과시키고, 둘째 명령은 틀린 코드를 3번 넣어 `agent05`를 잠급니다.
6. 대시보드의 "잠금 해제" 버튼으로 복구합니다. 이후 [대응 플레이북](docs/대응플레이북.md) 순서로 범위를 산정합니다.
7. 방어 OFF/ON 비교는 `scripts\benchmark.py`를 실행하면 `docs/`에 결과가 생성됩니다 (약 1~2분).

## 테스트
```powershell
.venv\Scripts\python -m pytest -q
```

## 발표 자료
- **[docs/presentation.pptx](docs/presentation.pptx)**: 15장짜리 PowerPoint 발표 자료(사고 → 구조 → 규칙 → 측정 결과 → 시연 → 보완 과정 → 3차 보완 → 쿼터 강화 → 시나리오 5·6·7 → 보안 점검 → 한계 → 정리, 발표자 노트 포함)
- **[docs/사고분석-대응보고서.pdf](docs/사고분석-대응보고서.pdf)**: 보고서 PDF(9쪽, 원문은 [사고분석-대응보고서.md](docs/사고분석-대응보고서.md))
- [docs/presentation.html](docs/presentation.html): 브라우저용 발표 자료(← → 키, F 전체화면)
