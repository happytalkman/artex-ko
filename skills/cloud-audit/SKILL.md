---
name: cloud-audit
description: AWS/GCP/Azure 클라우드 환경의 오구성과 과도한 권한을 감사한다. 메타데이터 서버(IMDS) 접근, 유출된 클라우드 자격 증명, 공개 스토리지 버킷, 과도한 IAM 권한, 전체 공개 보안 그룹을 점검할 때 사용.
---

# 클라우드 오구성 감사

클라우드 문제는 보통 둘 중 하나로 시작한다. (1) **애플리케이션 취약점(SSRF, RCE)으로 인스턴스 메타데이터에 닿는 경우**, (2) **소스·설정·환경 변수에서 클라우드 자격 증명을 얻은 경우**. 어느 쪽이든 목표는 그 자격 증명이 **무엇을 할 수 있는지**를 읽기 전용으로 증명하는 것이다.

## 경계 (반드시 지킬 것)

- 얻은 자격 증명으로는 **읽기·열거(List/Describe/Get)만** 한다. 리소스 생성·수정·삭제, 인스턴스 시작/중지, 보안 그룹 변경, 사용자/키 생성은 하지 않는다.
- 인가 범위에 있는 **계정·프로젝트·구독**인지 확인한다(`sts get-caller-identity` 의 Account, GCP project, Azure subscription). 범위 밖이면 거기서 멈추고 기록만 한다.
- 버킷 객체는 목록과 **샘플 몇 개의 메타데이터/앞부분**만 확인한다. 대량 다운로드하지 않는다.
- 비밀값(키, 토큰)은 evidence 에 **앞뒤 몇 글자만** 남기고 가린다.

## AWS

### IMDS (인스턴스 메타데이터)

SSRF 나 인스턴스 쉘에서:

```bash
# IMDSv1 (토큰 없이 응답하면 SSRF 로 자격 증명 탈취 가능 → 고위험)
curl -s -m 3 http://169.254.169.254/latest/meta-data/
curl -s -m 3 http://169.254.169.254/latest/meta-data/iam/security-credentials/          # 역할 이름
curl -s -m 3 http://169.254.169.254/latest/meta-data/iam/security-credentials/<역할>     # 임시 키
# IMDSv2 (PUT 으로 토큰 발급 필요 — 단순 GET SSRF 로는 못 씀)
TOKEN=$(curl -s -m 3 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
curl -s -m 3 -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/
```

`user-data`(`/latest/user-data`)에 하드코딩된 비밀이 자주 있다. ECS 는 `$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`(169.254.170.2), Lambda 는 환경 변수에 자격 증명이 있다.

### 자격 증명 권한 확인

```bash
export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_SESSION_TOKEN=...   # 얻은 키
bash <skill_dir>/scripts/aws_check.sh            # 아래 항목을 한 번에 점검
```

수동으로는: `aws sts get-caller-identity` → `aws iam list-attached-user-policies` / `list-attached-role-policies` → 정책 문서(`get-policy-version`)에서 `"Action":"*"`, `iam:PassRole`, `iam:Create*`, `sts:AssumeRole` 같은 권한 상승 경로를 찾는다.

### 공개 리소스

- **S3**: 버킷 이름 후보(회사명, 도메인, `-backup`, `-logs`, `-dev`)로 `aws s3 ls s3://<버킷> --no-sign-request`. 인증 없이 목록이 나오면 공개 버킷. `https://<버킷>.s3.amazonaws.com/` 의 XML 응답(`ListBucketResult` vs `AccessDenied` vs `NoSuchBucket`)으로도 구분한다.
- **보안 그룹**: `0.0.0.0/0` 에서 22/3389/DB 포트(3306, 5432, 6379, 9200, 27017) 허용.
- **RDS/EBS 스냅샷 공개**, **공개 RDS 인스턴스**(`PubliclyAccessible: true`).

## GCP

```bash
# 메타데이터 서버 (Metadata-Flavor 헤더 필수 — 헤더를 못 붙이는 SSRF 는 대부분 막힘)
curl -s -m 3 -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/project/project-id
curl -s -m 3 -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email
curl -s -m 3 -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/scopes
curl -s -m 3 -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
curl -s -m 3 -H 'Metadata-Flavor: Google' 'http://metadata.google.internal/computeMetadata/v1/instance/attributes/?recursive=true'   # startup-script 등
```

- 스코프가 `cloud-platform` 이면 서비스 계정 권한 전체를 쓸 수 있다. `gcloud projects get-iam-policy <프로젝트>` 로 역할 확인(`roles/owner`, `roles/editor` 는 고위험).
- 서비스 계정 키 JSON(`"type": "service_account"`)이 소스·버킷에 노출됐는지 찾는다.
- 공개 GCS: `curl https://storage.googleapis.com/<버킷>/` 또는 `gsutil ls gs://<버킷>`(인증 없이), IAM 에 `allUsers`/`allAuthenticatedUsers`.

## Azure

```bash
# IMDS (Metadata: true 헤더 필수)
curl -s -m 3 -H 'Metadata: true' 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'
# 관리 ID 토큰
curl -s -m 3 -H 'Metadata: true' 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/'
```

- 관리 ID 토큰으로 `GET https://management.azure.com/subscriptions?api-version=2020-01-01` → 접근 가능한 구독과 역할 할당 확인(`Owner`, `Contributor`).
- 스토리지: 소스·JS 에 노출된 **SAS 토큰**(`sv=…&sig=…`)의 권한(`sp=rwdl`)과 만료(`se=`), 컨테이너 익명 접근(`https://<계정>.blob.core.windows.net/<컨테이너>?restype=container&comp=list`).
- 연결 문자열(`DefaultEndpointsProtocol=…;AccountKey=…`) 노출.

## 자격 증명 찾는 곳

`.env`, `config.*`, `~/.aws/credentials`, `~/.config/gcloud/`, `~/.azure/`, CI 설정(`.github/workflows`, `.gitlab-ci.yml`), Docker 이미지 레이어, JS 번들(`AKIA[0-9A-Z]{16}`, `"private_key_id"`, `AccountKey=`), 프로세스 환경 변수(`/proc/*/environ`).

## 완료 기준

- [ ] 접근 경로(SSRF URL / 노출 위치)와 얻은 자격 증명의 **신원**(계정·역할·서비스 계정)
- [ ] 그 신원으로 확인한 권한 목록과, 권한 상승 가능성
- [ ] 공개 리소스(버킷·스냅샷·보안 그룹) 목록
- [ ] 한 일이 모두 읽기 전용이었음을 명시
- [ ] `report_finding` 으로 보고(SSRF → IMDS 자격 증명 탈취는 보통 critical/high). 비밀값은 가린다.
