#!/usr/bin/env python3
"""RFC 6238 TOTP 코드를 생성한다 (표준 라이브러리만 사용).

사용법:
    python3 totp.py <BASE32_SECRET>
    echo <BASE32_SECRET> | python3 totp.py -
    python3 totp.py 'otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&digits=6&period=30'

옵션:
    --digits N     코드 자릿수 (기본 6, otpauth URI 값이 우선)
    --period S     시간 간격 초 (기본 30)
    --algo NAME    sha1 | sha256 | sha512 (기본 sha1)
    --time T       유닉스 시각 지정 (테스트용; 기본 현재 시각)
    --wait         남은 유효 시간이 5초 미만이면 다음 코드까지 기다렸다가 출력

출력: 코드 한 줄 (stdout). 남은 유효 시간은 stderr 로 출력한다.
"""
import base64
import hashlib
import hmac
import struct
import sys
import time
from urllib.parse import parse_qs, unquote, urlparse

ALGOS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


def decode_secret(secret):
    s = secret.strip().replace(" ", "").replace("-", "").upper()
    s += "=" * (-len(s) % 8)
    return base64.b32decode(s, casefold=True)


def hotp(key, counter, digits=6, algo="sha1"):
    mac = hmac.new(key, struct.pack(">Q", counter), ALGOS[algo]).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp(key, t=None, digits=6, period=30, algo="sha1"):
    if t is None:
        t = time.time()
    return hotp(key, int(t // period), digits, algo)


def parse_otpauth(uri):
    """otpauth://totp/...?secret=...&digits=..&period=..&algorithm=.. → dict"""
    q = parse_qs(urlparse(uri).query)
    out = {"secret": unquote(q.get("secret", [""])[0])}
    if "digits" in q:
        out["digits"] = int(q["digits"][0])
    if "period" in q:
        out["period"] = int(q["period"][0])
    if "algorithm" in q:
        out["algo"] = q["algorithm"][0].lower()
    return out


def main(argv):
    args = list(argv[1:])
    opts = {"digits": 6, "period": 30, "algo": "sha1"}
    at, wait, secret = None, False, None
    i = 0
    try:
        while i < len(args):
            a = args[i]
            if a in ("-h", "--help"):
                print(__doc__.strip(), file=sys.stderr)
                return 0
            if a == "--digits":
                opts["digits"] = int(args[i + 1]); i += 2
            elif a == "--period":
                opts["period"] = int(args[i + 1]); i += 2
            elif a == "--algo":
                opts["algo"] = args[i + 1].lower(); i += 2
            elif a == "--time":
                at = float(args[i + 1]); i += 2
            elif a == "--wait":
                wait = True; i += 1
            elif secret is None:
                secret = a; i += 1
            else:
                raise ValueError(f"알 수 없는 인자: {a}")
    except (IndexError, ValueError) as e:
        print(f"인자 오류: {e}", file=sys.stderr)
        return 2

    if secret is None or secret == "-":
        secret = sys.stdin.readline()
    secret = secret.strip()
    if secret.lower().startswith("otpauth://"):
        opts.update(parse_otpauth(secret))
        secret = opts.pop("secret")
    if not secret:
        print("비밀값(base32)이 필요합니다", file=sys.stderr)
        return 2
    if opts["algo"] not in ALGOS:
        print(f"지원하지 않는 알고리즘: {opts['algo']}", file=sys.stderr)
        return 2
    if not 6 <= opts["digits"] <= 10 or opts["period"] <= 0:
        print("digits 는 6~10, period 는 양수여야 합니다", file=sys.stderr)
        return 2
    try:
        key = decode_secret(secret)
    except (ValueError, base64.binascii.Error):
        print("base32 비밀값이 올바르지 않습니다", file=sys.stderr)
        return 2

    now = time.time() if at is None else at
    remaining = opts["period"] - (now % opts["period"])
    if wait and at is None and remaining < 5:
        time.sleep(remaining + 0.2)
        now = time.time()
        remaining = opts["period"] - (now % opts["period"])
    print(totp(key, now, opts["digits"], opts["period"], opts["algo"]))
    print(f"남은 유효 시간: {int(remaining)}초", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
