# Tiny Second-hand Shopping Platform

화이트햇 스쿨 4기 시큐어 코딩 과제로 개발한 중고거래 플랫폼

## 주요 기능

- 회원가입 / 로그인 (비밀번호 정책 검증, 로그인 실패 잠금)
- 상품 등록 / 조회 / 검색 / 수정 / 삭제
- 실시간 전체 채팅 및 1:1 채팅 (Socket.IO)
- 유저/상품 신고 및 누적 신고 시 자동 제재
- 유저 간 송금
- 마이페이지 (소개글 수정, 비밀번호 변경)
- 관리자 대시보드 (유저 휴면/해제, 상품 차단/해제, 신고 내역 조회)

## 기술 스택

- Python 3 / Flask / Flask-SocketIO
- Flask-WTF (CSRF)
- Werkzeug Security (비밀번호 해시)
- SQLite3

## 환경 설정

### 1. 저장소 클론

```bash
git clone <이 저장소의 URL>
cd secure-coding
```

### 2. 가상환경 생성 (miniconda 기준)

```bash
conda create -n secure_coding python=3.11 -y
conda activate secure_coding
```

### 3. 의존성 설치

```bash
pip install flask flask-socketio flask-wtf werkzeug python-socketio eventlet
```

> `requirements.txt`가 저장소에 있다면 `pip install -r requirements.txt`로 대체하세요.

### 4. (선택) 환경변수 설정

```bash
# 배포/외부 접속 환경(ngrok 등)에서 Socket.IO 허용 도메인을 지정할 때만 필요
export SOCKETIO_ALLOWED_ORIGINS="https://your-ngrok-domain.ngrok-free.app"

# 배포 환경에서 세션 쿠키에 Secure 플래그를 적용하려면
export FLASK_ENV=production
```

로컬(`http://127.0.0.1:5000`)에서만 테스트한다면 위 환경변수는 설정하지 않아도 기본값으로 동작합니다.

## 실행 방법

### 서버 실행

```bash
python app.py
```

정상 실행 시 아래와 같이 출력됩니다.

```
* Running on http://127.0.0.1:5000
```

브라우저에서 `http://127.0.0.1:5000`으로 접속하면 됩니다. 최초 실행 시 `market.db` (SQLite) 파일이 자동으로 생성됩니다.

### 관리자 계정 생성

먼저 웹페이지에서 회원가입으로 일반 계정을 하나 만든 뒤, 아래 명령으로 해당 계정을 관리자로 승격합니다.

```bash
python app.py create-admin <가입한 username>
```

승격 후에는 로그아웃 → 재로그인해야 관리자 메뉴가 보입니다.

### 외부 접속 (ngrok, 선택)

```bash
ngrok http 5000
```

발급된 주소를 `SOCKETIO_ALLOWED_ORIGINS`에 넣고 서버를 재시작하세요.

## 데이터베이스 초기화

테스트 중 데이터를 모두 지우고 새로 시작하려면:

```bash
rm -f market.db
python app.py
```

## 보안 관련 특이사항

개발 과정에서 발견한 보안 약점과 수정 내역은 제출한 보고서(PDF)를 참고해주세요.
