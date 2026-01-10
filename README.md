# Local Security Scanner (로컬 보안 스캐너)

Windows 환경에서 컴퓨터의 보안 취약점을 점검하고 진단하는 도구입니다.

## 주요 기능

- ✅ 시스템 보안 설정 점검
- ✅ 네트워크 포트 및 서비스 확인
- ✅ 방화벽 상태 확인
- ✅ Windows 업데이트 상태 점검
- ✅ 파일 시스템 권한 검사
- ✅ 환경 변수 민감 정보 검사
- ✅ 실행 중인 프로세스 검사
- ✅ 패스워드 정책 확인
- ✅ **로그 파일 분석** (신규)
  - 실패한 로그인 시도 감지 (무차별 대입 공격 탐지)
  - 보안 로그 삭제 시도 감지
  - 계정 권한 변경 이벤트 분석
  - 시스템 오류 및 경고 분석
  - 의심스러운 서비스 설치 감지
- ✅ 상세한 진단 리포트 생성 (HTML, JSON)

## 설치 방법

```bash
pip install -r requirements.txt
```

## 사용 방법

```bash
python security_scanner.py
```

또는 상세 리포트를 원하는 경우:

```bash
python security_scanner.py --verbose
```

## 출력 형식

- HTML 리포트 (자동 생성, 브라우저에서 열어서 확인 가능)
- JSON 리포트 (프로그래밍 방식으로 분석 가능)
- 콘솔 출력 (터미널에서 즉시 확인)

## 사용 예시

### 보안 스캐너

#### 기본 실행 (JSON + HTML 리포트 생성)
```bash
python security_scanner.py
```

#### 상세 정보 포함 실행
```bash
python security_scanner.py --verbose
```

#### 콘솔 출력만
```bash
python security_scanner.py --output console
```

#### JSON 리포트만
```bash
python security_scanner.py --output json
```

#### HTML 리포트만
```bash
python security_scanner.py --output html
```

### 보안 교육 게임 🎮

#### 기본 실행 (10문제)
```bash
python security_game.py
```

#### 문제 개수 지정
```bash
python security_game.py --questions 15
```

#### 리더보드 확인
```bash
python security_game.py --leaderboard
```

#### 게임 특징
- 📚 다양한 보안 주제 (패스워드, 피싱, 네트워크 보안 등)
- 🎯 점수 및 레벨 시스템
- 🔥 연속 정답 스트릭 추적
- 💡 상세한 설명 제공
- 🏆 리더보드 기능

## 주의사항

이 도구는 관리자 권한으로 실행하는 것이 권장됩니다. 일부 시스템 정보 확인을 위해 관리자 권한이 필요할 수 있습니다.
