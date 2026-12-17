#!/usr/bin/env bash
# aws_check.sh — 현재 AWS 자격 증명/환경을 읽기 전용으로 빠르게 점검한다.
#
# 점검 항목:
#   1. IMDS 접근성 (IMDSv1 토큰 없이 응답하는지, IMDSv2 만 되는지)
#   2. 현재 신원 (sts get-caller-identity)
#   3. S3 버킷 목록 (s3 ls)
#   4. 0.0.0.0/0 · ::/0 인바운드를 허용하는 보안 그룹 (ec2 describe-security-groups)
#
# 사용법: bash aws_check.sh [--region ap-northeast-2] [--no-imds]
#   자격 증명은 환경 변수(AWS_ACCESS_KEY_ID 등)나 AWS_PROFILE 로 준다.
#   읽기/열거 호출만 한다. 어떤 리소스도 만들거나 바꾸지 않는다.
#   aws CLI 가 없으면 IMDS 점검만 수행한다.

set -u
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
CHECK_IMDS=1
while [ $# -gt 0 ]; do
  case "$1" in
    --region) REGION="${2:-}"; shift 2 ;;
    --no-imds) CHECK_IMDS=0; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "알 수 없는 인자: $1" >&2; exit 2 ;;
  esac
done

FINDINGS=0
finding() { FINDINGS=$((FINDINGS + 1)); echo "[!] $*"; }
info() { echo "[-] $*"; }
section() { echo; echo "=== $* ==="; }

# ---------------------------------------------------------------- 1. IMDS
if [ "$CHECK_IMDS" = 1 ]; then
  section "1. 인스턴스 메타데이터(IMDS)"
  if command -v curl >/dev/null 2>&1; then
    v1=$(curl -s -m 2 -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/ 2>/dev/null)
    token=$(curl -s -m 2 -X PUT http://169.254.169.254/latest/api/token \
      -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null)
    if [ "$v1" = "200" ]; then
      finding "IMDSv1 이 토큰 없이 응답함 — SSRF 로 인스턴스 역할 자격 증명 탈취 가능"
      role=$(curl -s -m 2 http://169.254.169.254/latest/meta-data/iam/security-credentials/ 2>/dev/null | head -1)
      [ -n "$role" ] && info "인스턴스 역할: $role (자격 증명 값은 출력하지 않음)"
    elif [ -n "$token" ]; then
      info "IMDSv2 만 응답함 (토큰 필요) — 단순 GET SSRF 로는 접근 불가"
      role=$(curl -s -m 2 -H "X-aws-ec2-metadata-token: $token" \
        http://169.254.169.254/latest/meta-data/iam/security-credentials/ 2>/dev/null | head -1)
      [ -n "$role" ] && info "인스턴스 역할: $role"
    else
      info "IMDS 응답 없음 (EC2 가 아니거나 차단됨)"
    fi
  else
    info "curl 이 없어 IMDS 점검을 건너뜀"
  fi
fi

if ! command -v aws >/dev/null 2>&1; then
  section "AWS CLI"
  info "aws CLI 가 PATH 에 없어 2~4번 점검을 건너뜀"
  echo; echo "발견 사항: ${FINDINGS}건"
  exit 0
fi

AWS=(aws --output json)
[ -n "$REGION" ] && AWS+=(--region "$REGION")

# ---------------------------------------------------------------- 2. 신원
section "2. 현재 신원"
if ident=$("${AWS[@]}" sts get-caller-identity 2>&1); then
  echo "$ident"
  arn=$(printf '%s' "$ident" | sed -n 's/.*"Arn": *"\([^"]*\)".*/\1/p')
  case "$arn" in
    *:root) finding "루트 계정 자격 증명임 — 모든 권한 보유" ;;
  esac
else
  info "신원 확인 실패(자격 증명 없음/무효): $(printf '%s' "$ident" | head -2)"
  echo; echo "발견 사항: ${FINDINGS}건"
  exit 0
fi

# ---------------------------------------------------------------- 3. S3
section "3. S3 버킷"
if buckets=$("${AWS[@]}" s3api list-buckets --query 'Buckets[].Name' --output text 2>&1); then
  # --output text: 이름이 탭/공백으로 구분된 한 줄 (없으면 빈 줄 또는 None)
  buckets=$(printf '%s' "$buckets" | tr '\t' '\n' | grep -v '^None$' | grep -v '^$' || true)
  n=$(printf '%s' "$buckets" | grep -c . || true)
  if [ "$n" -gt 0 ]; then
    finding "이 자격 증명으로 S3 버킷 ${n}개 열거 가능"
    printf '%s\n' "$buckets" | sed 's/^/    /'
  else
    info "버킷 없음"
  fi
else
  info "s3:ListAllMyBuckets 권한 없음 ($(printf '%s' "$buckets" | head -1))"
fi

# ---------------------------------------------------------------- 4. 보안 그룹
section "4. 전체 공개 인바운드 보안 그룹"
if sgs=$("${AWS[@]}" ec2 describe-security-groups \
    --query 'SecurityGroups[?IpPermissions[?IpRanges[?CidrIp==`0.0.0.0/0`] || Ipv6Ranges[?CidrIpv6==`::/0`]]].{id:GroupId,name:GroupName,vpc:VpcId,rules:IpPermissions[?IpRanges[?CidrIp==`0.0.0.0/0`] || Ipv6Ranges[?CidrIpv6==`::/0`]].{proto:IpProtocol,from:FromPort,to:ToPort}}' \
    2>&1); then
  if printf '%s' "$sgs" | grep -q '"id"'; then
    finding "0.0.0.0/0 또는 ::/0 인바운드를 허용하는 보안 그룹이 있음"
    printf '%s\n' "$sgs"
    for p in 22 3389 3306 5432 6379 9200 27017 11211; do
      if printf '%s' "$sgs" | grep -Eq "\"from\": *$p[,}]|\"from\": *$p$"; then
        finding "민감 포트 $p 가 전체 공개됨"
      fi
    done
    if printf '%s' "$sgs" | grep -q '"proto": *"-1"'; then
      finding "모든 프로토콜/포트가 전체 공개된 규칙이 있음"
    fi
  else
    info "전체 공개 인바운드 규칙 없음${REGION:+ (리전 $REGION)}"
  fi
else
  info "ec2:DescribeSecurityGroups 실패 ($(printf '%s' "$sgs" | head -1))"
fi

echo
echo "발견 사항: ${FINDINGS}건 (모두 읽기 전용 점검 결과 — 직접 검증 후 보고할 것)"
