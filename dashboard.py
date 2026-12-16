"""Home status: one read-only view, no external traffic unless explicitly configured."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from probes import STATES, endpoint, iso, measure, runtime_secret, validate

ROOT = Path(__file__).resolve().parent
FILES = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
         "/app.js": ("app.js", "text/javascript")}
HISTORY = 36
PRIVATE = [ipaddress.ip_network(c) for c in ("127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]


def aggregate(rows, stamp, ttl):
    counts = {k: sum(r["state"] == k for r in rows) for k in STATES}
    state = "down" if counts["down"] else ("unknown" if counts["unknown"] or not rows else "ok")
    return dict(version=1, checkedAt=iso(stamp), ttlSeconds=ttl, status=state, counts=counts)


def push_credentials():
    url = os.environ.get("SUMMARY_URL", "")
    site = runtime_secret("SITE_SERVICE_TOKEN")
    key = runtime_secret("INGEST_TOKEN")
    u = endpoint(url)
    if not (u.scheme == "https" and u.port in (None,443) and u.path == "/api/summary"
            and re.fullmatch(r"[A-Za-z0-9.-]+\.chatgpt\.site", u.hostname)
            and site and re.fullmatch(r"[A-Za-z0-9._~+/=-]{32,256}", key) and site != key
            and all(c.isascii() and 32 < ord(c) < 127 for c in site+key)):
        raise ValueError("비공개 Site URL 또는 두 개의 별도 인증 키 확인")
    return u, {"OAI-Sites-Authorization":"Bearer "+site, "Authorization":"Bearer "+key,
               "Content-Type":"application/json"}


def push(credentials, summary):
    # Rebuild, instead of forwarding any local object, to keep the wire format closed.
    if not summary["checkedAt"]:
        return False
    u, headers = credentials
    safe = {k:summary[k] for k in ("version","checkedAt","ttlSeconds","status")}
    safe["counts"] = {k:int(summary["counts"][k]) for k in STATES}
    conn = http.client.HTTPSConnection(u.hostname, 443, timeout=5)
    try:
        conn.request("POST", "/api/summary", json.dumps(safe).encode(), headers)
        res = conn.getresponse()
        if res.status != 200:
            return False
        try:
            raw = res.read(1025)
            return len(raw) <= 1024 and json.loads(raw).get("accepted") is True
        except (ValueError, AttributeError):
            return False
    finally:
        conn.close()


def demo_rows():
    return [
        ("n8n · 외부", "외부 경로", "http", "내부 응답이 정상이라면 프록시와 외부 DNS, TLS 인증서부터 확인하세요."),
        ("Synology NAS", "장비", "beszel", "마지막 수집 시각과 NAS의 에이전트 연결을 확인하세요."),
        ("Mac mini", "장비", "beszel", "전원과 유선 네트워크 연결을 확인하세요."),
        ("n8n · 내부", "서비스", "http", "로컬 응답과 데이터베이스 연결을 확인하세요."),
        ("Vaultwarden", "컨테이너", "docker", "컨테이너 헬스체크 결과와 최근 로그를 확인하세요."),
        ("Minecraft", "서비스", "tcp", "게임 접속과 서버 시작 완료 로그를 별도로 확인하세요."),
        ("Uptime Kuma", "모니터링", "http", "상태 페이지의 최근 점검 기록을 확인하세요."),
        ("Beszel", "모니터링", "http", "허브와 에이전트의 연결을 확인하세요.")
    ]


def demo_config():
    return {"title":"홈랩 시뮬레이션", "interval":30, "ttlSeconds":120,
            "checks":[dict(name=n,group=g,kind=k,hint=h) for n,g,k,h in demo_rows()]}


class Board:
    def __init__(self, config, demo=False, credentials=None):
        self.cfg, self.demo, self.credentials = config, demo, credentials
        self.lock = threading.Lock()
        self.last = None
        self.outbound = "off" if not credentials else "pending"
        self.rows = []
        for item in config["checks"]:
            row = {k:item[k] for k in ("name","group","kind","hint","link") if k in item}
            row.update(state="unknown", note="첫 점검 대기", ms=None, when=None, history=[])
            self.rows.append(row)

    def update(self, samples, stamp):
        with self.lock:
            effective = {}
            for item, row, (state,note,ms,checked) in zip(self.cfg["checks"], self.rows, samples):
                blocked = effective.get(item.get("dependsOn"))
                if blocked:
                    state, note, ms = "unknown", "상위 장애: " + blocked, None
                effective[item["name"]] = blocked or (item["name"] if state == "down" else None)
                hist = (row["history"] + [state])[-HISTORY:]
                row.update(state=state, note=note, ms=ms, when=checked, history=hist)
            self.last = stamp

    def view(self, at=None):
        now = time.time() if at is None else at
        ttl = self.cfg["ttlSeconds"]
        with self.lock:
            rows = [dict(row) for row in self.rows]
            last, outbound = self.last, self.outbound
        stale = last is None or not -5 <= now - last < ttl
        for row in rows:
            checked = row.pop("when")
            row["checkedAt"] = iso(checked)
            if stale or checked is None or not -5 <= now - checked < ttl:
                row.update(state="unknown", note="점검 결과 만료" if checked else "첫 점검 대기", ms=None)
        return dict(summary=aggregate(rows,last,ttl), rows=rows, stale=stale,
                    demo=self.demo, title=self.cfg["title"], interval=self.cfg["interval"], export=outbound)

    def simulate(self):
        stamp = time.time()
        for n in range(HISTORY):
            now = stamp-(HISTORY-1-n)*self.cfg["interval"]
            values = [("ok","HTTP 200",72),("ok","Beszel · 8초 전 자료",14),
                      ("ok","Beszel · 18초 전 자료",15),("ok","HTTP 200",23),
                      ("ok","헬스체크 통과",31),("ok","포트 응답 · 기능 미검증",7),
                      ("ok","HTTP 200",21),("ok","HTTP 200",14)]
            if n >= HISTORY-6:
                values[0] = ("down","HTTP 502",154)
            if n >= HISTORY-3:
                values[1] = ("unknown","Beszel 데이터 시각 확인",None)
            self.update([(*v,now) for v in values], now)

    def loop(self):
        interval = self.cfg["interval"]
        with ThreadPoolExecutor(max_workers=10) as pool:
            while True:
                begin = time.monotonic()
                if self.demo:
                    self.simulate()
                else:
                    samples = list(pool.map(measure,self.cfg["checks"]))
                    self.update(samples, time.time())
                    if self.credentials:
                        try:
                            sent = push(self.credentials, self.view()["summary"])
                        except Exception:
                            sent = False
                        with self.lock:
                            self.outbound = "sent" if sent else "failed"
                time.sleep(max(1.0, interval - (time.monotonic()-begin)))


def handler(board, allowed_hosts):
    class ReadOnly(BaseHTTPRequestHandler):
        server_version = "HomeStatus"
        sys_version = ""

        def setup(self):
            super().setup()
            self.connection.settimeout(8)

        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.headers.get("Host","").split(":")[0].lower() not in allowed_hosts:
                return self.send_error(403)
            if self.headers.get("Sec-Fetch-Site") == "cross-site" and self.path.startswith("/api/"):
                return self.send_error(403)
            if self.path in FILES:
                filename, mime = FILES[self.path]
                content = (ROOT / "web" / filename).read_bytes()
            elif self.path in ("/api/status","/api/summary"):
                data = board.view()
                if self.path == "/api/summary":
                    if board.demo:
                        return self.send_error(404)
                    data = data["summary"]
                mime = "application/json"
                content = json.dumps(data,ensure_ascii=False).encode()
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type",mime+"; charset=utf-8")
            self.send_header("Content-Length",str(len(content)))
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Cache-Control","no-store")
            self.send_header("Cross-Origin-Resource-Policy","same-origin")
            self.send_header("Content-Security-Policy","default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(content)
    return ReadOnly


def main():
    p = argparse.ArgumentParser()
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo",action="store_true")
    mode.add_argument("--config",type=Path)
    p.add_argument("--port",type=int,default=19475)
    p.add_argument("--bind",default="127.0.0.1")
    p.add_argument("--allow-host",action="append",default=[])
    p.add_argument("--push",action="store_true")
    p.add_argument("--once",action="store_true",help="No listener, never pushes")
    a = p.parse_args()
    if a.push and (a.demo or a.once):
        p.error("데모와 일회성 점검은 전송할 수 없습니다.")
    try:
        addr = ipaddress.IPv4Address(a.bind)
        if not any(addr in net for net in PRIVATE) and not (
                a.bind=="0.0.0.0" and os.getenv("DASHBOARD_CONTAINER")=="1" and a.allow_host):
            raise ValueError()
        if not all(re.fullmatch(r"[a-zA-Z0-9.-]+", v) for v in a.allow_host):
            raise ValueError()
        cfg = demo_config() if a.demo else validate(json.loads(a.config.read_text(encoding="utf-8")))
        credentials = push_credentials() if a.push else None
    except (KeyError,ValueError,TypeError,OSError,AttributeError):
        p.error("바인딩, 설정 파일 또는 인증 환경변수를 확인하세요.")
    board = Board(cfg,a.demo,credentials)
    if a.once:
        if a.demo:
            board.simulate()
        else:
            with ThreadPoolExecutor(max_workers=10) as pool:
                board.update(list(pool.map(measure,cfg["checks"])),time.time())
        print(json.dumps(board.view(),ensure_ascii=False,indent=2))
        return
    hosts = {"127.0.0.1","localhost",a.bind} | {v.lower() for v in a.allow_host}
    with ThreadingHTTPServer((a.bind,a.port),handler(board,hosts)) as server:
        threading.Thread(target=board.loop,daemon=True).start()
        print("Home Status · http://%s:%d/" % server.server_address,flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
