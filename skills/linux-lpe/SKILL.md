---
name: linux-lpe
description: 호스트 쉘 획득 후 Linux 권한 상승 경로를 체계적으로 탐색한다. 저권한 쉘을 얻었거나 root/다른 사용자 권한이 목표일 때 사용.
---

# Linux 권한 상승(LPE) 탐색

**인가된 대상**에서 이미 확보한 저권한 쉘을 출발점으로, root(또는 목표 사용자) 권한까지의 경로를 찾고 **증거를 남긴다**.

## 경계

| 허용 | 금지 |
|---|---|
| 열거·설정 확인·인가 범위 안의 익스플로잇 실행 | 서비스 중단을 일으킬 수 있는 커널 익스플로잇을 **확인 없이** 실행 |
| 증명용 최소 행위(`id`, root 소유 파일 읽기) | 계정 추가·비밀번호 변경·백도어 등 지속성 확보 |
| 작업 디렉터리에 임시 파일 작성 | 시스템 파일 덮어쓰기(필요하면 백업 후, 증명 뒤 원복) |

커널 익스플로잇은 **최후 수단**이다. 크래시 위험이 있으므로 다른 경로를 모두 확인한 뒤, 운영 환경이면 실행 전에 근거를 결론에 적는다.

## 1단계: 기본 정찰 (먼저, 빠르게)

```bash
id; hostname; uname -a; cat /etc/os-release 2>/dev/null
sudo -n -l 2>/dev/null            # 비밀번호 없이 가능한 sudo
ls -la /home /root 2>/dev/null
env | grep -iE 'pass|secret|token|key' 2>/dev/null
```

## 2단계: 체크리스트 (우선순위 순)

1. **sudo 오구성**: `sudo -l` 결과의 `NOPASSWD`, `(ALL)`, 와일드카드 인자, `env_keep+=LD_PRELOAD`. 바이너리별 탈출법은 GTFOBins 방식으로 확인한다(`vim`, `find`, `less`, `awk`, `python`, `tar` 등).
2. **SUID/SGID 바이너리**: `find / -perm -4000 -type f 2>/dev/null`. 표준 목록(`passwd`, `su`, `mount` 등) 밖의 것, 특히 사용자 정의 바이너리를 `strings`/`ltrace`로 본다.
3. **Capabilities**: `getcap -r / 2>/dev/null` → `cap_setuid`, `cap_dac_read_search`, `cap_sys_admin` 이 붙은 인터프리터.
4. **쓰기 가능한 root 실행 경로**
   - cron: `cat /etc/crontab; ls -la /etc/cron.*; ls -la /var/spool/cron 2>/dev/null` → root 가 실행하는 스크립트가 쓰기 가능한지.
   - systemd: 쓰기 가능한 `*.service`/`*.timer`, `ExecStart` 대상.
   - PATH 하이재킹: root 스크립트가 상대 경로로 부르는 명령 + 쓰기 가능한 PATH 디렉터리.
5. **민감 파일 권한**: 쓰기 가능한 `/etc/passwd`, 읽기 가능한 `/etc/shadow`, 백업(`*.bak`, `*.old`), `.bash_history`, 설정 파일 속 평문 비밀번호(DB, 웹 앱 `.env`).
6. **그룹 멤버십**: `docker`(→ `docker run -v /:/mnt`), `lxd`, `disk`, `adm`(로그), `sudo`/`wheel`.
7. **컨테이너·마운트**: `/var/run/docker.sock` 접근, `/.dockerenv`, NFS `no_root_squash`(`cat /etc/exports`).
8. **로컬 서비스**: `ss -lntp` → 127.0.0.1 에만 열린 root 서비스(DB, 관리 패널).
9. **커널**: `uname -r` 로 버전을 확인하고 알려진 LPE(CVE)와 대조. 실행은 위 경계를 따른다.

## 3단계: 자동 열거 결과 정리

LinPEAS 를 쓸 수 있으면 출력을 파일로 저장한 뒤 파서로 우선순위를 뽑는다:

```bash
./linpeas.sh -a > linpeas.out 2>&1      # 대상 호스트에서
python3 <skill_dir>/scripts/linpeas_parse.py linpeas.out    # 또는 cat linpeas.out | python3 ... -
```

출력은 `{category, detail, priority}` JSON 배열이다(`high` → `medium` → `low` 순). `high` 항목부터 2단계 체크리스트로 **직접 검증**한다. 파서 결과만으로 취약하다고 결론 내리지 않는다.

## 완료 기준

- [ ] `id` 출력에 `uid=0(root)`(또는 목표 사용자)가 찍힌 **명령과 출력**을 확보
- [ ] 사용한 경로(오구성 위치, 명령 순서)를 재현 가능하게 기록
- [ ] `report_finding` 으로 보고: vulnclass 예 `Privilege Escalation`, evidence 에 명령·출력 원문, 가능하면 `cvss_vector`(로컬이면 `AV:L`)
- [ ] 바꾼 파일이 있으면 원복 여부 명시

경로를 못 찾았다면 확인한 항목과 각각 막힌 이유를 결론에 남긴다.
