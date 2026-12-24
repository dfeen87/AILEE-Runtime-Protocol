"""Loopback-only unified observatory preview; no authority or write endpoints."""
import argparse
import datetime as dt
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
from pathlib import Path
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request

HERE=Path(__file__).resolve().parent
FROZEN=HERE.parent/'phase40c'
sys.path.insert(0,str(FROZEN))
from adapter import read_inputs, live_records, BOUNDARY, URLS, digest, read, decode, canonical, iso, require
from evidence_export import Scope,MAX_AGE

MODE_OFFLINE='FROZEN_CAPTURE_REPLAY'
MODE_LIVE='LIVE_THIRD_PARTY_REPORTS_READ_ONLY'
UPSTREAM=URLS['observation_url']
MAX_RESPONSE=128_000
REFRESH_SECONDS=60
ASSETS={'/':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','text/javascript; charset=utf-8'),'/style.css':('style.css','text/css; charset=utf-8')}
HEADERS={'Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
         'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
         'Permissions-Policy':'camera=(), microphone=(), geolocation=()'}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise urllib.error.HTTPError(UPSTREAM,502,'Unexpected redirect',{},None)

def fetch_public_state():
    """Only the fixed HTTPS GET; redirect disabled, verification enabled."""
    opener=urllib.request.build_opener(NoRedirect(),
                                      urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req=urllib.request.Request(UPSTREAM,method='GET',headers={'Accept':'application/json','User-Agent':'AILEE-40E-LocalPreview/0.1'})
    begin=time.monotonic()
    with opener.open(req,timeout=8) as resp:
        require(resp.status==200 and resp.geturl()==UPSTREAM,'unexpected upstream response')
        require(resp.headers.get_content_type()=='application/json','unexpected content type')
        length=resp.headers.get('Content-Length')
        require(length is None or (length.isdigit() and int(length)<=MAX_RESPONSE),'oversized upstream response')
        body=bytearray()
        while True:
            part=resp.read(min(16384,MAX_RESPONSE-len(body)+1))
            require(time.monotonic()-begin<=10,'upstream read exceeded budget')
            if not part:break
            body.extend(part)
            require(len(body)<=MAX_RESPONSE,'oversized upstream response')
    return bytes(body)

class Preview:
    def __init__(self,live=False,fetcher=fetch_public_state,clock=lambda:time.time_ns()//1_000_000,monotonic=time.monotonic):
        pin=(FROZEN/'capture-pin.sha256').read_text().strip()
        capture,manifest,graph,fixture,verdict=read_inputs(FROZEN/'inputs',pin)
        live_records(fixture,capture)
        self.model={'schema':'ailee-local-model-view-v1','scope':'BOUNDED_SIMULATED_MODEL_ONLY',
                    'integrity_sha256':graph['integrity_sha256'],'site_manifest_sha256':manifest['integrity_sha256'],
                    'vertices':verdict['vertices'],'relationships':verdict['edges'],
                    'graph':graph['payload']['graph'],'boundary':BOUNDARY}
        self.fixture=fixture;self.mode=MODE_LIVE if live else MODE_OFFLINE
        self.fetcher=fetcher;self.clock=clock;self.monotonic=monotonic
        self.lock=threading.Lock();self.last_attempt=None;self.cache=None
        self.assets={path:(read(HERE/'public'/filename),mime) for path,(filename,mime) in ASSETS.items()}
    def get_observations(self):
        if self.mode==MODE_OFFLINE:
            return 200,{'schema':'ailee-local-observation-view-v1','mode':self.mode,'status':'FROZEN_NOT_LIVE',
                         'received_at_ms':None,'state':self.fixture,'boundary':BOUNDARY}
        with self.lock:
            moment=self.monotonic()
            if self.cache is not None and moment-self.last_attempt<REFRESH_SECONDS:
                return self.cache
            self.last_attempt=moment
            try:
                raw=self.fetcher();require(isinstance(raw,bytes) and len(raw)<=MAX_RESPONSE,'invalid transport response')
                actual=decode(raw);now=self.clock()
                live_records(actual,{'acquired_at_utc':iso(now)})
                outcome=(200,{'schema':'ailee-local-observation-view-v1','mode':self.mode,'status':'REPORTED',
                               'received_at_ms':now,'state':actual,'boundary':BOUNDARY})
            except (ValueError,KeyError,TypeError,AttributeError,IndexError,OSError,OverflowError,RecursionError,urllib.error.URLError,http.client.HTTPException):
                outcome=(503,{'schema':'ailee-local-observation-view-v1','mode':self.mode,'status':'UPSTREAM_UNAVAILABLE',
                              'received_at_ms':self.clock(),'state':None,'boundary':BOUNDARY})
            # Cache errors too: refreshes cannot produce unbounded requests.
            self.cache=outcome
            return outcome

def handler(preview):
    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.0'
        def log_message(self,*args):pass
        def reply(self,status,body,mime='application/json; charset=utf-8'):
            self.send_response(status)
            self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(body)))
            for k,v in HEADERS.items():self.send_header(k,v)
            self.end_headers()
            if self.command!="HEAD":self.wfile.write(body)
        def send_json(self,status,value):self.reply(status,canonical(value))
        def allowed(self):
            host=f'127.0.0.1:{self.server.server_address[1]}'
            return (self.headers.get('Host')==host and self.headers.get('Origin') in (None,'http://'+host)
                    and self.headers.get('Sec-Fetch-Site') in (None,'none','same-origin'))
        def do_GET(self):
            if not self.allowed():return self.send_json(403,{'error':'LOCAL_ORIGIN_ONLY'})
            if self.path in preview.assets:
                body,mime=preview.assets[self.path];return self.reply(200,body,mime)
            if self.path=='/api/model':return self.send_json(200,preview.model)
            if self.path=='/api/live':
                status,value=preview.get_observations(); return self.send_json(status,value)
            return self.send_json(404,{'error':'UNKNOWN_FIXED_ROUTE'})
        def deny(self):self.send_json(405,{'error':'READ_ONLY'})
        do_POST=do_PUT=do_PATCH=do_DELETE=do_OPTIONS=do_HEAD=deny
    return Handler

def make_server(preview,port=8765):
    return ThreadingHTTPServer(('127.0.0.1',port),handler(preview))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--live',action='store_true')
    p.add_argument('--port',type=int,default=8765);a=p.parse_args()
    require(1024<=a.port<=65535,'choose a nonprivileged local port')
    preview=Preview(live=a.live)
    with make_server(preview,a.port) as server:
        print(f'Local preview ({preview.mode}): http://127.0.0.1:{a.port}/',flush=True)
        try:server.serve_forever()
        except KeyboardInterrupt:pass

if __name__=='__main__':main()
