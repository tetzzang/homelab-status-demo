import http.client
import json
import os
from pathlib import Path
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import probes
from dashboard import Board, aggregate, demo_config, handler, push, push_credentials

CFG = Path(__file__).resolve().parents[1] / "config.example.json"


class BoardTests(unittest.TestCase):
    def setUp(self):
        self.cfg = probes.validate(json.loads(CFG.read_text()))
        self.board = Board(self.cfg)
        self.now = time.time()

    def test_empty_stale_future(self):
        self.assertIsNone(self.board.view()["summary"]["checkedAt"])
        self.assertEqual(aggregate([],None,120)["status"],"unknown")
        self.board.update([("ok","HTTP 200",1,self.now)]*4,self.now)
        self.assertEqual(self.board.view(self.now)["summary"]["status"],"ok")
        for at in (self.now+120,self.now-60):
            self.assertEqual(self.board.view(at)["summary"]["counts"]["unknown"],4)

    def test_dependency_history_and_priority(self):
        samples = [(s,"-",1,self.now) for s in ["down","down","ok","unknown"]]
        for i in range(50):
            self.board.update(samples,self.now)
        v = self.board.view()
        self.assertEqual(v["summary"]["counts"],dict(ok=1,down=1,unknown=2))
        self.assertEqual(v["summary"]["status"],"down")
        self.assertEqual(len(v["rows"][0]["history"]),36)
        self.assertIn("상위 장애",v["rows"][1]["note"])
        self.board.update([("unknown","-",None,self.now)]+samples[1:],self.now)
        self.assertEqual(self.board.view()["rows"][1]["state"],"down")

    def test_reject_untrusted_fields(self):
        for u in ("file:///test","http://user:pass@host/","https://host/?token=secret","https://host\\x/"):
            with self.assertRaises(ValueError):
                probes.endpoint(u)
        for extra in (dict(kind="docker",container="--help"),dict(kind="beszel",url="http://host/",authEnv="BESZEL_READ"),
                      dict(dependsOn="unknown"),dict(kind="arbitrary"),dict(kind="tcp",host="host",port=0)):
            with self.assertRaises(ValueError):
                probes.validate({"checks":[dict(self.cfg["checks"][0],**extra)]})

    def test_sources(self):
        for status,state in ((1,"ok"),(0,"down"),(2,"unknown"),(3,"unknown")):
            entries = [{"time":probes.iso(self.now),"status":status},{"time":probes.iso(self.now-300),"status":0}]
            self.assertEqual(probes.source_status({"kind":"kuma","monitor":42},{"heartbeatList":{"42":entries}},self.now)[0],state)
        for status,state in (("up","ok"),("down","down"),("pending","unknown")):
            self.assertEqual(probes.source_status({"kind":"beszel"},{"updated":probes.iso(self.now),"status":status},self.now)[0],state)
        for at in (self.now-300,self.now+300):
            self.assertEqual(probes.source_status({"kind":"beszel"},{"updated":probes.iso(at),"status":"up"},self.now)[0],"unknown")

    @patch("probes.subprocess.run")
    def test_docker_readonly(self,run):
        for output,state in (("running healthy","ok"),("running","ok"),("running unhealthy","down"),
                             ("exited","down"),("running starting","unknown")):
            run.return_value.stdout=output
            self.assertEqual(probes.docker_status("demo")[0],state)
            self.assertEqual(run.call_args.args[0][:2],["docker","inspect"])

    @patch("probes.http_get",side_effect=ConnectionRefusedError)
    def test_down_vs_missing_data(self,_):
        self.assertEqual(probes.measure({"kind":"http"})[0],"down")
        self.assertEqual(probes.measure({"kind":"kuma"})[0],"unknown")
        self.assertEqual(probes.measure({"kind":"pending"})[0],"unknown")

    def test_loopback_user_path(self):
        with ThreadingHTTPServer(("127.0.0.1",0),handler(self.board,{"127.0.0.1"})) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True)
            worker.start()
            try:
                for path,status in (("/",200),("/app.css",200),("/app.js",200),("/api/status",200),
                                    ("/api/summary",200),("/config.local.json",404),("/.git/config",404)):
                    c=http.client.HTTPConnection(*server.server_address,timeout=2)
                    c.request("GET",path)
                    response=c.getresponse()
                    self.assertEqual(response.status,status)
                    raw=response.read()
                    if path=="/api/summary":
                        payload=json.loads(raw)
                        self.assertEqual(set(payload),{"version","checkedAt","ttlSeconds","status","counts"})
                        self.assertNotIn("rows",payload)
                    c.close()
                url="http://127.0.0.1:%d/"%server.server_port
                self.assertEqual(probes.measure(dict(kind="http",url=url))[0],"ok")
                self.assertEqual(probes.measure(dict(kind="tcp",host="127.0.0.1",port=server.server_port))[0],"ok")
                for method,host,status in (("POST","127.0.0.1",501),("GET","other.invalid",403)):
                    c=http.client.HTTPConnection(*server.server_address,timeout=2)
                    c.request(method,"/api/status",headers={"Host":host})
                    self.assertEqual(c.getresponse().status,status)
                    c.close()
                self.board.demo=True
                self.assertEqual(probes.measure(dict(kind="http",url=url+"api/summary"))[1],"HTTP 404")
            finally:
                server.shutdown()
                worker.join()

    @patch("dashboard.http.client.HTTPSConnection")
    def test_export_contract_mock_only(self,connection):
        env={"SUMMARY_URL":"https://lab.example.chatgpt.site/api/summary",
             "SITE_SERVICE_TOKEN":"A"*40,"INGEST_TOKEN":"B"*40}
        with patch.dict(os.environ,env):
            spec=push_credentials()
            for url in ("http://lab.chatgpt.site/api/summary","https://lab.chatgpt.site.bad.example/api/summary"):
                with patch.dict(os.environ,{"SUMMARY_URL":url}):
                    with self.assertRaises(ValueError):
                        push_credentials()
        conn=connection.return_value
        conn.getresponse.return_value.status=200
        conn.getresponse.return_value.read.return_value=b'{"accepted":true}'
        self.assertFalse(push(spec,self.board.view()["summary"]))
        self.board.update([("ok","SECRET",1,self.now)]*4,self.now)
        payload=self.board.view()["summary"]
        self.assertTrue(push(spec,dict(payload,debug="SECRET")))
        method,path,body,headers=conn.request.call_args.args
        self.assertEqual((method,path),("POST","/api/summary"))
        self.assertEqual(json.loads(body),payload)
        self.assertNotIn(b"SECRET",body)
        conn.getresponse.return_value.read.return_value=b"<html>Login</html>"
        self.assertFalse(push(spec,payload))
        self.assertEqual(headers["Authorization"],"Bearer "+env["INGEST_TOKEN"])
        self.assertEqual(headers["OAI-Sites-Authorization"],"Bearer "+env["SITE_SERVICE_TOKEN"])

    def test_demo(self):
        b=Board(demo_config(),demo=True)
        b.simulate()
        self.assertEqual(b.view()["summary"]["counts"],dict(ok=6,unknown=1,down=1))
        self.assertEqual(b.view()["export"],"off")


if __name__=="__main__":
    unittest.main()
