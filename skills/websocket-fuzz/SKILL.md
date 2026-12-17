---
name: websocket-fuzz
description: WebSocket 연결의 핸드셰이크(Origin 검증·CSWSH), 메시지 타입 열거, 인증·권한 우회, 메시지 필드 입력 퍼징을 수행한다. ws:// 또는 wss:// 엔드포인트, Socket.IO, SignalR 을 발견했을 때 사용.
---

# WebSocket 보안 테스트

WebSocket 은 핸드셰이크 이후 HTTP 프록시 로그에 메시지가 잘 남지 않아 점검이 빠지기 쉽다. **인가된 대상**에서 아래 순서로 본다.

## 경계

- 메시지는 수 초 간격으로 보내고, 대량 전송(초당 수십 건 이상)이나 대용량 프레임으로 서버를 압박하지 않는다.
- 다른 사용자에게 실제로 전달되는 기능(채팅 브로드캐스트, 알림 발송)에는 XSS 페이로드를 보내지 않는다. 자기 계정이나 테스트 채널에서만 확인한다.

## 도구

- **Python `websockets`**(권장, 스크립트화 쉬움): `pip install websockets` 가 안 되면 아래 curl 핸드셰이크와 `websocat`/`wscat` 를 쓴다.
- **브라우저 자동화**: `playwright-cli` 스킬로 실제 페이지를 열어 정상 메시지 흐름을 관찰한다(DevTools의 WS 프레임과 같은 정보).
- Socket.IO 는 엔진 프로토콜(`40`, `42["event",{…}]`)을 따라야 한다. 일반 WS 클라이언트로 붙을 때는 `?EIO=4&transport=websocket` 경로를 쓴다.

```python
# ws_probe.py — 메시지 하나 보내고 응답을 출력
import asyncio, json, sys, websockets
async def main(url, msg, headers):
    async with websockets.connect(url, additional_headers=headers, open_timeout=10) as ws:
        await ws.send(msg)
        try:
            while True:
                print(await asyncio.wait_for(ws.recv(), timeout=5))
        except asyncio.TimeoutError:
            pass
asyncio.run(main(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}))
```

구버전 `websockets` 는 `additional_headers` 대신 `extra_headers` 를 쓴다.

## 1단계: 핸드셰이크 분석

```bash
curl -si -N "https://target/ws" \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
  -H 'Origin: https://evil.example' --max-time 5 | head -20
```

- `101 Switching Protocols` 가 **위조 Origin** 으로도 오고, 인증이 **쿠키**로만 이뤄지면 Cross-Site WebSocket Hijacking(CSWSH) 후보다. 정상 Origin, 위조 Origin, Origin 없음 세 경우를 비교한다.
- 토큰이 URL 쿼리(`?token=`)로 전달되면 로그·Referer 유출 위험을 기록한다.
- `ws://`(평문) 허용 여부, 서브프로토콜(`Sec-WebSocket-Protocol`) 목록을 확인한다.

## 2단계: 메시지 타입 열거

1. 정상 사용 중 오가는 메시지를 수집한다(브라우저 관찰, JS 번들에서 `ws.send(`, `socket.emit(`, `type:`/`action:`/`event:` 키 검색).
2. 메시지 구조(예: `{"type":"subscribe","channel":"…"}`)를 정리하고 **타입 값 목록**을 만든다.
3. 번들에서만 보이고 UI 에서는 안 쓰는 타입(`admin*`, `debug`, `broadcast`, `kick`, `setRole`)을 표시한다.
4. 알 수 없는 타입을 보냈을 때의 오류 메시지로 서버가 받는 타입 목록이 새는지 본다.

## 3단계: 인증·권한 우회

같은 메시지를 다음 조건에서 보내고 결과를 표로 정리한다:

| 조건 | 확인 |
|---|---|
| 인증 없이 연결 | 연결 자체가 되는가, 어떤 타입이 동작하는가 |
| 만료·변조된 토큰 | 거부되는가 |
| 연결 **후** 로그아웃·토큰 폐기 | 기존 연결이 계속 유효한가(세션 무효화 누락) |
| 저권한 계정으로 관리자 타입 | 실행되는가 |
| 다른 사용자의 채널/방/ID 구독 | 남의 메시지·데이터가 오는가(IDOR) |

## 4단계: 입력 퍼징

메시지 필드마다 아래 범주를 **하나씩** 넣고 응답·오류·지연을 관찰한다:

- 타입 혼동: 문자열 자리에 숫자/배열/객체/`null`, 매우 긴 문자열(수 KB 이내)
- SQL/NoSQL: `'`, `' OR '1'='1`, `{"$ne":null}`, `{"$gt":""}`
- 명령/경로: `;id`, `$(id)`, `../../etc/passwd`
- XSS(저장형): 자기 계정 화면에만 표시되는 필드에 `<img src=x onerror=alert(1)>` → 다른 화면에서 렌더링되는지 확인
- 프로토타입 오염(Node 서버): `{"__proto__":{"isAdmin":true}}`
- 잘못된 JSON, 빈 프레임, 바이너리 프레임

오류 메시지에 스택 트레이스·쿼리가 나오거나, 응답 시간이 페이로드에 따라 달라지면 기록한다.

## 증거 남기기

WebSocket 메시지는 HTTP 트래픽 기록에 안 남을 수 있다. 스크립트 출력(보낸 메시지, 받은 메시지, 시각)을 그대로 `report_finding` 의 evidence 에 넣는다. 핸드셰이크 HTTP 요청은 트래픽 ID 가 있으면 `traffic_refs` 로 묶는다.

## 완료 기준

- [ ] 핸드셰이크: Origin 검증, 인증 방식, 평문 허용 여부
- [ ] 메시지 타입 목록(관찰 / 번들에서만 발견 구분)
- [ ] 3단계 인증·권한 결과표
- [ ] 퍼징한 필드와 이상 반응
- [ ] 확인된 문제는 재현 스크립트와 출력과 함께 보고
