"""Local-only, operator-defined probes. No parameters ever come from the browser."""
import hmac
import secrets
from pathlib import Path
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

STATES = ("ok", "down", "unknown")
KINDS = ("tcp", "http", "docker", "kuma", "beszel", "minecraft", "observer", "pending")
TIMEOUT = 4
MAX_BODY = 1024 * 1024


def iso(t):
    if t is None:
        return None
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_time(s):
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:  # Uptime Kuma heartbeat timestamps are UTC
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def runtime_secret(name):
    value = os.environ.get(name)
    path = os.environ.get(name + "_FILE")
    if value is not None and path:
        raise ValueError("인증값은 한 가지 방식만 사용하세요.")
    if not path:
        return value or ""
    with Path(path).open("rb") as source:
        data = source.read(8193)
    if len(data) > 8192:
        raise ValueError("인증 파일이 너무 큽니다.")
    return data.decode("ascii").removesuffix("\n").removesuffix("\r")



def endpoint(url):
    if not isinstance(url, str) or not url.isascii() or any(ord(c) < 33 for c in url) or "\\" in url:
        raise ValueError("URL")
    u = urlsplit(url)
    if (u.scheme not in ("http", "https") or not u.hostname or u.username is not None
            or u.fragment or u.query or u.port == 0):
        raise ValueError("URL")
    return u


def validate(c):
    if not isinstance(c, dict) or set(c) - {"checks", "interval", "ttlSeconds", "title"}:
        raise ValueError("설정 키 확인")
    c.setdefault("interval", 30)
    c.setdefault("ttlSeconds", 120)
    c.setdefault("title", "홈랩")
    if not (type(c["interval"]) is int and 10 <= c["interval"] <= 300
            and type(c["ttlSeconds"]) is int and max(30, 2*c["interval"]) <= c["ttlSeconds"] <= 900
            and isinstance(c["title"], str) and len(c["title"]) <= 50):
        raise ValueError("시간 또는 제목 확인")
    if not isinstance(c.get("checks"), list) or not 1 <= len(c["checks"]) <= 48:
        raise ValueError("점검 항목은 1~48개")
    seen = set()
    for item in c["checks"]:
        k = item["kind"]
        if k not in KINDS or set(item) - {"kind","name","group","hint","link","url","expect",
                                           "host","port","container","monitor","maxAge","authEnv","dependsOn","source"}:
            raise ValueError("점검 유형 또는 필드 확인")
        for field in ("name", "group", "hint"):
            if not isinstance(item.get(field), str) or not 0 < len(item[field]) <= 200:
                raise ValueError("표시 항목 확인")
        if item["name"] in seen:
            raise ValueError("중복 이름")
        if "dependsOn" in item and item["dependsOn"] not in seen:
            raise ValueError("상위 점검은 앞에 먼저 정의하세요")
        seen.add(item["name"])
        if "link" in item:
            endpoint(item["link"])
        if k in ("http", "beszel", "kuma", "observer"):
            u = endpoint(item["url"])
            if k == "http":
                expected = item.get("expect", [200])
                if not isinstance(expected, list) or not expected or not all(type(x) is int and 100 <= x < 600 for x in expected):
                    raise ValueError("기대 응답 코드 확인")
            elif not (type(item.get("maxAge", 180)) is int and 30 <= item.get("maxAge", 180) <= 900):
                raise ValueError("데이터 만료 시간 확인")
            if k == "observer":
                ip = ipaddress.IPv4Address(u.hostname)
                if (u.scheme != "http" or u.path != "/v1/summary" or item["source"] not in ("kuma","beszel")
                        or not any(ip in ipaddress.ip_network(net) for net in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))):
                    raise ValueError("비공개 관측기 주소 확인")
            if k == "beszel":
                if u.scheme != "https" or not re.fullmatch(r"BESZEL_[A-Z0-9_]+", item["authEnv"]):
                    raise ValueError("Beszel HTTPS·변수명 확인")
            if k == "kuma" and not re.fullmatch(r"[0-9]+", str(item["monitor"])):
                raise ValueError("모니터 ID 확인")
        elif k in ("tcp", "minecraft"):
            if not re.fullmatch(r"[A-Za-z0-9:._-]{1,255}", item["host"]) or not (type(item["port"]) is int and 1 <= item["port"] <= 65535):
                raise ValueError("TCP 주소 확인")
        elif k == "docker" and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", item["container"]):
            raise ValueError("컨테이너 이름 확인")
    return c


def http_get(item):
    u = endpoint(item["url"])
    cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = cls(u.hostname, u.port, timeout=TIMEOUT)
    headers = {"User-Agent":"HomeStatus/1", "Accept":"application/json, */*"}
    if item["kind"] == "observer":
        key = runtime_secret("MAC_MONITOR_KEY")
        if not re.fullmatch(r"[a-f0-9]{64}", key):
            return "unknown", "관측기 인증 미설정"
        observer_key = bytes.fromhex(key)
        nonce = secrets.token_hex(16)
        headers["X-Home-Nonce"] = nonce
        headers["X-Home-Request"] = hmac.digest(observer_key, ("GET\n"+u.path+"\n"+nonce).encode(), "sha256").hex()
    if item["kind"] == "beszel":
        auth = os.getenv(item["authEnv"])
        if not auth:
            return "unknown", "읽기 권한 미설정"
        headers["Authorization"] = auth
    try:
        conn.request("GET", u.path or "/", headers=headers)
        res = conn.getresponse()
        if item["kind"] == "http":
            return ("ok" if res.status in item.get("expect", [200]) else "down"), "HTTP %d" % res.status
        if res.status != 200:
            return "unknown", "수집원 HTTP %d" % res.status
        cap = 16384 if item["kind"] == "observer" else MAX_BODY
        raw = res.read(cap+1)
        if len(raw) > cap:
            return "unknown", "수집원 응답 크기 초과"
        if item["kind"] == "observer":
            prefix = ("200\n"+u.path+"\n"+nonce+"\n").encode()
            signed = hmac.digest(observer_key,prefix+raw,"sha256").hex()
            provided = res.getheader("X-Home-Response","")
            if not re.fullmatch(r"[a-f0-9]{64}",provided) or not hmac.compare_digest(signed,provided):
                return "unknown", "관측기 인증 확인"
        return source_status(item, json.loads(raw), time.time())
    finally:
        conn.close()


def source_status(item, data, now):
    if item["kind"] == "observer":
        if type(data.get("version")) is not int or data["version"] != 1:
            return "unknown", "관측기 형식 확인"
        age = now - parse_time(data["checkedAt"])
        if age < -5 or age > 15:
            return "unknown", "관측기 시각 확인"
        record = data["results"][item["source"]]
        state = record["status"]
        if state not in STATES or record.get("checkedAt") is None:
            return "unknown", "관측 자료 없음"
        tag = "Mac 관측기"
        ts = parse_time(record["checkedAt"])
    elif item["kind"] == "kuma":
        records = data["heartbeatList"][str(item["monitor"])]
        latest = max(records, key=lambda x: parse_time(x["time"]))
        ts = parse_time(latest["time"])
        v = latest["status"]
        state = {0:"down", 1:"ok"}.get(v, "unknown") if type(v) is int else "unknown"
        tag = "Kuma"
    else:
        ts = parse_time(data["updated"])
        state = {"up":"ok", "down":"down"}.get(data["status"], "unknown")
        tag = "Beszel"
    age = int(now-ts)
    if age < -10 or age > item.get("maxAge", 180):
        return "unknown", tag+" 데이터 시각 확인"
    return state, "%s · %d초 전 자료" % (tag, max(0,age))


def varint(value):
    value &= 0xFFFFFFFF
    result = bytearray()
    while value >= 0x80:
        result.append((value & 0x7F) | 0x80)
        value >>= 7
    result.append(value)
    return bytes(result)


class StatusPacketError(ValueError):
    """The Java port replied without a valid status packet."""


def read_varint(read):
    value = 0
    for i in range(5):
        byte = read(1)[0]
        if i == 4 and byte > 0x0F:
            raise StatusPacketError()
        value |= (byte & 0x7F) << (i * 7)
        if byte < 0x80:
            return value
    raise StatusPacketError()


def minecraft_status(host, port):
    # Java Server List Ping only. No account, player query, login or RCON packet.
    name = host.encode("ascii")
    if not 0 < len(name) <= 255:
        raise StatusPacketError()
    # Direction is handshake to status (1), versus login (2).
    handshake = (b"\x00" + varint(-1) + varint(len(name)) + name
                 + struct.pack(">H", port) + b"\x01")
    deadline = time.monotonic() + TIMEOUT

    def remaining():
        s = deadline - time.monotonic()
        if s <= 0:
            raise TimeoutError()
        return s

    with socket.create_connection((host, port), timeout=remaining()) as conn:
        conn.settimeout(remaining())
        conn.sendall(varint(len(handshake)) + handshake + b"\x01\x00")

        def read(count):
            out = bytearray()
            while len(out) < count:
                conn.settimeout(remaining())
                chunk = conn.recv(count - len(out))
                if not chunk:
                    raise StatusPacketError()
                out.extend(chunk)
            return bytes(out)

        n = read_varint(read)
        if not 3 <= n <= 131072:
            raise StatusPacketError()
        packet = memoryview(read(n))
        offset = 0

        def take(count):
            nonlocal offset
            if offset + count > len(packet):
                raise StatusPacketError()
            chunk = packet[offset:offset+count]
            offset += count
            return chunk

        if read_varint(take) != 0:
            raise StatusPacketError()
        length = read_varint(take)
        if len(packet) != offset + length:
            raise StatusPacketError()
        try:
            data = json.loads(bytes(take(length)))
        except (UnicodeError, ValueError, RecursionError) as e:
            raise StatusPacketError() from e
        version = data.get("version") if isinstance(data, dict) else None
        if not isinstance(version, dict) or type(version.get("protocol")) is not int:
            raise StatusPacketError()
    return "ok", "Java 상태 응답 · 실제 접속 및 Bedrock 미검증"


def docker_status(name):
    # Opt-in local CLI only. Do not mount the Docker socket in a deployed container.
    args = ["docker","inspect","--type","container","--format",
            "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",name]
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=TIMEOUT, text=True, check=True)
    values = result.stdout.split()
    if values == ["running", "healthy"]:
        return "ok","헬스체크 통과"
    if values == ["running"]:
        return "ok","실행 중 · 기능 미검증"
    if values == ["running", "unhealthy"]:
        return "down","헬스체크 실패"
    if values and values[0] in ("exited","dead","restarting","paused"):
        return "down","실행 중단 또는 재시작"
    return "unknown","상태 미확정"


def probe(item):
    k = item["kind"]
    if k == "pending":
        return "unknown","연동 대기"
    if k == "docker":
        return docker_status(item["container"])
    if k == "minecraft":
        return minecraft_status(item["host"], item["port"])
    if k == "tcp":
        with socket.create_connection((item["host"], item["port"]), timeout=TIMEOUT):
            return "ok", "포트 응답 · 기능 미검증"
    return http_get(item)


def measure(item):
    start = time.monotonic()
    direct = "down" if item["kind"] in ("http","tcp","minecraft") else "unknown"
    try:
        state, note = probe(item)
    except socket.gaierror:
        state, note = "unknown","주소 해석 실패"
    except ssl.SSLCertVerificationError:
        state, note = direct,"TLS 인증서 확인 실패"
    except (socket.timeout, TimeoutError):
        state, note = direct,"응답 시간 초과"
    except StatusPacketError:
        state, note = "unknown","유효한 Java 상태 응답 없음"
    except ConnectionRefusedError:
        state, note = direct,"연결 거부"
    except (ConnectionError, http.client.HTTPException, ssl.SSLError):
        state, note = direct,"연결 실패"
    except Exception:
        state, note = "unknown","수집 경로·형식 확인 필요"
    ms = round((time.monotonic() - start)*1000) if state != "unknown" else None
    return state, note, ms, time.time()
