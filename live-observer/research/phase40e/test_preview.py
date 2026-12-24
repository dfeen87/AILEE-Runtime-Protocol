import copy
import http.client
import json
import threading
import unittest
import urllib.error
from preview import (Preview,make_server,FROZEN,MODE_OFFLINE,MODE_LIVE,UPSTREAM,MAX_RESPONSE,NoRedirect,canonical)
from pathlib import Path

RAW=(FROZEN/'inputs/live-state.json').read_bytes()
FIXTURE=json.loads(RAW)
NOW=FIXTURE['server_time_ms']+10

class PreviewTests(unittest.TestCase):
    def test_offline_default_no_network(self):
        def forbidden():raise AssertionError('network called in offline mode')
        p=Preview(fetcher=forbidden)
        self.assertEqual(p.model['vertices'],541)
        self.assertEqual(p.model['relationships'],544)
        status,view=p.get_observations()
        self.assertEqual((status,view['mode'],view['status']),(200,MODE_OFFLINE,'FROZEN_NOT_LIVE'))
        self.assertEqual(view['state'],FIXTURE)
    def test_live_cache_throttle_and_no_stale_success_on_error(self):
        times=[100.0];clock=[NOW];calls=[];fail=[False]
        def fetch():
            calls.append(1)
            if fail[0]:raise OSError('synthetic upstream unavailable')
            return RAW
        p=Preview(live=True,fetcher=fetch,clock=lambda:clock[0],monotonic=lambda:times[0])
        status,x=p.get_observations()
        self.assertEqual((status,x['mode'],x['status']),(200,MODE_LIVE,'REPORTED'))
        self.assertEqual(len(calls),1)
        times[0]+=59;self.assertEqual(p.get_observations(),(status,x));self.assertEqual(len(calls),1)
        times[0]+=1;fail[0]=True
        status,x=p.get_observations();self.assertEqual(status,503);self.assertIsNone(x['state']);self.assertEqual(len(calls),2)
        times[0]+=10;self.assertEqual(p.get_observations()[0],503);self.assertEqual(len(calls),2)
    def test_malformed_or_false_observation_is_unavailable(self):
        mutants=[]
        for key,value in [('authority',True),('node_validated',True),('freshness','STALE'),('server_time_ms',NOW-360000),('history',[])]:
            x=copy.deepcopy(FIXTURE);x[key]=value;mutants.append(canonical(x))
        x=copy.deepcopy(FIXTURE);x['history'][1]=copy.deepcopy(x['history'][0]);mutants.append(canonical(x))
        mutants.extend([b'bad',b'x'*(MAX_RESPONSE+1)])
        for raw in mutants:
            with self.subTest(raw=raw[:80]):
                p=Preview(live=True,fetcher=lambda:raw,clock=lambda:NOW)
                status,data=p.get_observations();self.assertEqual(status,503);self.assertIsNone(data['state'])
    def test_loopback_fixed_routes_and_read_only(self):
        p=Preview()
        with make_server(p,0) as server:
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            try:
                port=server.server_address[1];self.assertEqual(server.server_address[0],'127.0.0.1')
                def request(method,path,headers=None):
                    c=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
                    c.request(method,path,headers=headers or {});r=c.getresponse();b=r.read();h=dict(r.getheaders());c.close();return r.status,h,b
                for path in ('/','/app.js','/style.css','/api/model','/api/live'):
                    status,h,b=request('GET',path);self.assertEqual(status,200);self.assertEqual(h['Cache-Control'],'no-store')
                    self.assertNotIn('Access-Control-Allow-Origin',h);self.assertIn("connect-src 'self'",h['Content-Security-Policy'])
                for path in ('/api/live?url=https://example.invalid','/api/collect','/../preview.py','/favicon.ico'):
                    self.assertEqual(request('GET',path)[0],404)
                for method in ('POST','PUT','DELETE','PATCH','OPTIONS','HEAD'):
                    self.assertEqual(request(method,'/api/live')[0],405)
                self.assertEqual(request('GET','http://example.invalid/api/live')[0],403)
                self.assertEqual(request('GET','http://example.invalid/api/live',{'Host':f'127.0.0.1:{port}'})[0],404)
                self.assertEqual(request('GET','/api/live',{'Host':'evil.invalid'})[0],403)
                self.assertEqual(request('GET','/api/live',{'Origin':'https://evil.invalid'})[0],403)
                self.assertEqual(request('GET','/api/live',{'Sec-Fetch-Site':'cross-site'})[0],403)
            finally:server.shutdown();t.join(5)
    def test_redirect_is_rejected(self):
        with self.assertRaises(urllib.error.HTTPError) as error:NoRedirect().redirect_request(None,None,302,'Found',{},'https://example.invalid')
        error.exception.close()
        self.assertEqual(UPSTREAM,'https://ailee-live-observer.ailee-live-observer.workers.dev/api/state')

if __name__=='__main__':unittest.main()
