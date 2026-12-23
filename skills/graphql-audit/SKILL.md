---
name: graphql-audit
description: GraphQL 엔드포인트의 인트로스펙션 노출, 쿼리 깊이·복잡도 제한, 뮤테이션 인증 누락, 객체 단위 권한 우회(IDOR), 배칭 공격을 테스트한다. /graphql 같은 엔드포인트를 찾았을 때 사용.
---

# GraphQL 보안 감사

엔드포인트 발견은 `api-recon` 스킬을 먼저 쓴다(JS 번들에서 `/graphql`, `/api/graphql`, `/v1/graphql`, `/query`, `gql` 문자열, `operationName` 등). 여기서는 찾은 엔드포인트를 **인가 범위 안에서** 점검한다.

## 경계

- 파괴적 뮤테이션(`delete*`, `remove*`, `drop*`, 결제·송금, 대량 메일)은 **실행하지 않는다**. 인증 누락 여부는 존재하지 않는 ID나 권한 오류 메시지 차이로 판단한다.
- 깊이·배칭 공격은 **작은 규모로 응답 시간 증가만 확인**한다. 서비스가 느려지면 즉시 멈춘다.

## 0단계: 엔드포인트 확인

```bash
U=https://target/graphql
curl -s -X POST "$U" -H 'Content-Type: application/json' -d '{"query":"{__typename}"}'
# GET 허용 여부 (CSRF 가능성)
curl -s "$U?query=%7B__typename%7D"
```

`{"data":{"__typename":"Query"}}` 가 오면 GraphQL 이다. GET 이 되면 상태 변경 뮤테이션의 CSRF 가능성을 기록한다.

## 1단계: 인트로스펙션

```bash
curl -s -X POST "$U" -H 'Content-Type: application/json' \
  -d '{"query":"query{__schema{queryType{name} mutationType{name} types{name kind fields{name args{name type{name kind ofType{name kind}}} type{name kind ofType{name kind}}}}}}"}' > schema.json
```

- 성공하면 운영 환경 인트로스펙션 노출 자체가 정보 노출(보통 low)이다. 스키마를 저장하고 **민감해 보이는 타입·필드**(`password`, `token`, `secret`, `role`, `isAdmin`, `internal`, `debug`, `user(id:)`)를 뽑는다.
- 막혀 있으면:
  - 필드 제안 오류로 이름을 복원한다: 일부러 틀린 필드(`{usr}`)를 보내 `Did you mean "user"?` 메시지를 모은다.
  - `__type(name:"User"){fields{name}}` 처럼 부분 인트로스펙션이 열려 있는지 본다.
  - JS 번들 속 `gql\`` 쿼리 문자열로 실제 사용 중인 연산을 모은다.

## 2단계: 깊이·복잡도 제한

순환 관계(예: `user → posts → author → posts …`)가 있으면 깊이를 늘려 가며 응답 시간을 잰다:

```bash
# 깊이 3 → 6 → 10 순서로 늘리며 time 으로 비교. 오류 없이 점점 느려지면 제한 없음.
time curl -s -X POST "$U" -H 'Content-Type: application/json' \
  -d '{"query":"{user(id:1){posts{author{posts{author{posts{title}}}}}}}"}'
```

별칭(alias) 중복으로 한 요청에 같은 필드를 수십 번 요청하는 것도 확인한다(`a1:user(id:1){id} a2:user(id:1){id} …`). 제한이 없으면 DoS 위험으로 보고하되 실제로 서비스를 느리게 만들 만큼 키우지 않는다.

## 3단계: 뮤테이션 인증 누락

1. 스키마(또는 수집한 연산)에서 뮤테이션 목록을 만든다.
2. 각 뮤테이션을 **인증 헤더 없이**, 그리고 **낮은 권한 계정 토큰으로** 무해한 인자(존재하지 않는 ID 등)를 넣어 호출한다.
3. 응답을 비교한다: 인증 오류(`Unauthorized`, `FORBIDDEN`) vs 검증 오류(`not found`, `invalid input`). **검증 오류까지 내려갔다면 인증 검사를 통과한 것**이다.
4. 관리자용으로 보이는 뮤테이션(`updateRole`, `setAdmin`, `createUser`, `updateConfig`)을 우선 본다.

## 4단계: 객체 단위 권한(IDOR/BOLA)

- 내 계정으로 받은 ID 를 다른 값(인접 숫자, 다른 계정에서 얻은 UUID)으로 바꿔 `user(id:)`, `order(id:)`, `node(id:)` 를 조회한다.
- Relay 전역 ID 는 보통 base64(`User:42`)다. 디코딩해 숫자만 바꾸고 다시 인코딩한다.
- 목록 쿼리의 필터 인자(`userId`, `ownerId`, `orgId`)를 다른 값으로 바꾼다.
- 응답에 나오면 안 되는 필드(다른 사용자의 `email`, `phone`, 내부 필드)가 보이는지 확인한다.

## 5단계: 배칭 공격

```bash
# 배열 배칭: 한 HTTP 요청에 여러 연산
curl -s -X POST "$U" -H 'Content-Type: application/json' \
  -d '[{"query":"mutation{login(u:\"a\",p:\"1\"){token}}"},{"query":"mutation{login(u:\"a\",p:\"2\"){token}}"}]'
```

배열 배칭이나 별칭 배칭이 되면 **요청 횟수 기반 속도 제한(로그인·OTP 시도 제한) 우회**가 가능하다. 확인은 2~5개 정도의 소규모 배치로만 한다. 실제 무차별 대입은 하지 않는다.

## 기타 확인 항목

- 오류 메시지의 스택 트레이스·SQL 노출(`extensions.exception`)
- 인자를 통한 주입: 문자열 인자에 SQL/NoSQL 페이로드를 넣어 오류 차이 관찰
- `__schema` 외 디버그 필드, GraphiQL/Playground UI(`/graphiql`, `/playground`) 공개 여부

## 완료 기준

- [ ] 엔드포인트, 인트로스펙션 노출 여부, 스키마 확보 방법 기록
- [ ] 뮤테이션별 무인증·저권한 호출 결과표(인증 오류 / 검증 오류 / 성공)
- [ ] IDOR 확인 결과(요청·응답 원문)
- [ ] 깊이·배칭 제한 유무
- [ ] 확인된 문제는 요청/응답을 evidence 에 넣고, 해당 트래픽 ID 를 `traffic_refs` 로 묶어 `report_finding` 으로 보고
