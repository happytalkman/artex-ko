# TOTP(2단계 인증) 로그인 자동화

로그인에 TOTP(Google Authenticator 류 6자리 코드)가 필요할 때, **운영자가 제공한 테스트 계정의 TOTP 비밀값**으로 코드를 만들어 입력한다.

> 비밀값은 작업 설명·자산 정보·운영자 메시지로 **명시적으로 받은 것만** 쓴다. 다른 사용자의 2FA 를 우회하거나 비밀값을 추측하지 않는다. 비밀값과 코드는 evidence 에 원문으로 남기지 않는다.

## 1. 코드 생성: `scripts/totp.py`

표준 라이브러리만 쓰는 RFC 6238 구현이다.

```bash
python3 <skill_dir>/scripts/totp.py JBSWY3DPEHPK3PXP            # → 6자리 코드
python3 <skill_dir>/scripts/totp.py --wait JBSWY3DPEHPK3PXP     # 유효 시간이 5초 미만이면 다음 코드까지 대기
python3 <skill_dir>/scripts/totp.py 'otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&digits=6&period=30'
echo "$TOTP_SECRET" | python3 <skill_dir>/scripts/totp.py -     # 셸 기록에 비밀값을 남기지 않으려면
```

- 코드는 stdout, 남은 유효 시간은 stderr 로 나온다.
- QR 코드만 받았다면 디코딩한 `otpauth://` URI 를 그대로 넘긴다(digits/period/algorithm 을 자동으로 읽음).
- 코드가 계속 틀리면 대상 서버와 시계가 어긋났을 수 있다. `date -u` 로 확인하고, `--time $(( $(date +%s) + 30 ))` 처럼 앞뒤 간격 코드를 시험해 본다(시도 횟수 제한에 주의).

## 2. playwright-cli 로 입력

```bash
playwright-cli open https://target/login
playwright-cli snapshot                         # 필드 ref 확인
playwright-cli fill e12 "testuser"
playwright-cli fill e13 "$TEST_PASSWORD"
playwright-cli click e14                        # 로그인 버튼
playwright-cli snapshot                         # OTP 입력 화면의 ref 확인

CODE=$(python3 <skill_dir>/scripts/totp.py --wait "$TOTP_SECRET" 2>/dev/null)
playwright-cli fill e20 "$CODE"
playwright-cli click e21                        # 확인 버튼
playwright-cli snapshot                         # 로그인 성공 확인
```

자릿수마다 칸이 나뉜 OTP 입력(6개 input)은 첫 칸을 클릭한 뒤 `playwright-cli type "$CODE"` 로 키 입력을 보내면 대부분 자동으로 다음 칸으로 넘어간다.

## 3. 세션 재사용

TOTP 는 30초마다 바뀌므로 매번 로그인하지 말고, 로그인에 성공하면 상태를 저장해 재사용한다([storage-state.md](storage-state.md) 참고):

```bash
playwright-cli state-save auth.json
# 이후
playwright-cli state-load auth.json
```

## 4. 테스트할 만한 2FA 결함 (인가 범위 안에서)

- OTP 단계를 건너뛰고 로그인 후 URL 로 바로 접근되는가(1단계 인증만으로 세션 발급)
- 같은 코드를 두 번 쓸 수 있는가(재사용 방지 누락)
- 이전/다음 간격 코드가 몇 개까지 허용되는가(허용 창이 지나치게 넓음)
- OTP 시도 횟수 제한이 있는가 — **확인은 2~3회 오입력으로만** 하고 무차별 대입은 하지 않는다
- 응답 본문이나 쿠키에 OTP·비밀값이 노출되는가
