#!/usr/bin/env python3
"""ISA DNS-to-DoH proxy black-box integration tests. No zone tests.
Python 3 stdlib only. Run: python3 tests/test_isa_proxy.py --binary ./isa-dnsproxy
"""
import argparse
import collections
import contextlib
import datetime
import http.server
import ipaddress
import os
import queue
import re
import select
import signal
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

BINARY = os.path.abspath("./isa-dnsproxy")
DNS_MAX = 65535
LOG_RE = re.compile(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d) ((?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:]+\]):\d{1,5} (-|\.|(?:(?:[^\sA-Z\\.;()@$"]|\\[0-9]{3}|\\[.;()@$"\\])+\.)+) (-|[A-Z][A-Z0-9-]*|TYPE\d+) (local|blocked|forwarded|invalid|dropped) (-|[A-Z]+|RCODE\d+)$')
QTYPE = {"A":1,"NS":2,"CNAME":5,"SOA":6,"MX":15,"AAAA":28,"IXFR":251,"AXFR":252,"ANY":255,"HTTPS":65}
RCODE = {0:"NOERROR",1:"FORMERR",2:"SERVFAIL",3:"NXDOMAIN",4:"NOTIMP",5:"REFUSED"}
def u16(x): return struct.pack("!H",x)
def header(msg):
    if len(msg)<12: raise ValueError("short DNS")
    return struct.unpack("!HHHHHH",msg[:12])
def encode_name(name):
    if name==".": return b"\0"
    parts=name.rstrip(".").split(".")
    return b"".join(bytes([len(x.encode("ascii"))])+x.encode("ascii") for x in parts)+b"\0"
def question(name="example.org.",typ=1,cls=1,ident=0x1234,flags=0x0100,edns=None):
    q=encode_name(name)+struct.pack("!HH",typ,cls)
    extra=b""
    if edns is not None:
        extra=b"\0"+struct.pack("!HHIH",41,edns,0,0)
    return struct.pack("!HHHHHH",ident,flags,1,0,0,bool(extra))+q+extra
def skip_name(b,p):
    start=p
    jumped=False
    seen=set()
    for _ in range(130):
        if p>=len(b): raise ValueError("name truncated")
        v=b[p]
        if v&0xc0==0xc0:
            if p+1>=len(b): raise ValueError("pointer truncated")
            target=((v&63)<<8)|b[p+1]
            if target in seen: raise ValueError("pointer loop")
            seen.add(target)
            if not jumped: end=p+2
            jumped=True
            p=target
        elif v&0xc0:
            raise ValueError("bad label")
        elif v==0:
            return end if jumped else p+1
        else:
            p+=1+v
            if p>len(b): raise ValueError("label truncated")
    raise ValueError("name loop")
def parse_dns(b):
    h=header(b)
    p=12
    questions=[]
    for _ in range(h[2]):
        start=p
        p=skip_name(b,p)
        if p+4>len(b): raise ValueError("question truncated")
        questions.append(b[start:p+4])
        p+=4
    sections=[]
    for count in h[3:]:
        rr=[]
        for _ in range(count):
            start=p
            p=skip_name(b,p)
            if p+10>len(b): raise ValueError("rr truncated")
            typ,cls,ttl,ln=struct.unpack("!HHIH",b[p:p+10])
            p+=10
            if p+ln>len(b): raise ValueError("rdata truncated")
            rr.append((typ,cls,ttl,b[p:p+ln],b[start:p+ln]))
            p+=ln
        sections.append(rr)
    if p!=len(b): raise ValueError("trailing DNS bytes")
    return h,questions,sections
def reply(q,rcode=0,answer=True,large=0,flags=None,with_opt=False):
    h,questions,_=parse_dns(q)
    if len(questions)!=1: raise ValueError("invalid query")
    qbytes=questions[0]
    ident=0
    rf=(0x8180|rcode) if flags is None else flags
    records=b""
    count=0
    if rcode==0 and answer:
        for i in range(max(1,large)):
            records+=b"\xc0\x0c"+struct.pack("!HHIH",1,1,123+i,4)+bytes([203,0,113,(i%250)+1])
            count+=1
    opt=b"\0"+struct.pack("!HHIH",41,1232,0,0) if with_opt else b""
    return struct.pack("!HHHHHH",ident,rf,1,count,0,bool(opt))+qbytes+records+opt
class ThreadingHTTPServer(socketserver.ThreadingMixIn,http.server.HTTPServer):
    daemon_threads=True
    allow_reuse_address=True
class MockHandler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*args): pass
    def do_POST(self):
        n=int(self.headers.get("Content-Length","0"))
        data=self.rfile.read(n)
        s=self.server.state
        with s.lock:
            s.requests.append((self.path,dict(self.headers),data,time.monotonic()))
            mode=s.mode
            delay=s.delay
            rcode=s.rcode
            opts=s.opts
            big=s.big
            raw=s.raw
        if delay: time.sleep(delay)
        if mode=="redirect":
            self.send_response(302)
            self.send_header("Location","/dns-query")
            self.send_header("Content-Length","0")
            self.end_headers()
            return
        if mode=="error":
            self.send_response(503)
            self.send_header("Content-Length","0")
            self.end_headers()
            return
        if mode=="invalid":
            body=b"bad"
        elif mode=="raw":
            body=raw
        else:
            try: body=reply(data,rcode=rcode,large=big,with_opt=opts)
            except Exception: body=b"bad"
        self.send_response(200)
        self.send_header("Content-Type","application/dns-message")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        try: self.wfile.write(body)
        except (BrokenPipeError,ConnectionResetError): pass
class State:
    def __init__(self):
        self.lock=threading.Lock()
        self.requests=[]
        self.mode="normal"
        self.delay=0
        self.rcode=0
        self.opts=False
        self.big=0
        self.raw=b""
    def configure(self,**kwargs):
        with self.lock:
            for k,v in kwargs.items(): setattr(self,k,v)
    def snapshot(self):
        with self.lock: return list(self.requests)
class Proxy:
    def __init__(self,upstream,blocks=None,address="127.0.0.1",timeout=3,extra=None,default_address=False):
        self.tmp=tempfile.TemporaryDirectory(prefix="isa-test-")
        self.port=free_port()
        self.stdout=Path(self.tmp.name)/"stdout"
        self.stderr=Path(self.tmp.name)/"stderr"
        args=[BINARY,"-u",upstream,"-p",str(self.port),"-w",str(timeout)]
        if not default_address: args+=["-a",address]
        if blocks is not None:
            f=Path(self.tmp.name)/"blocks.txt"
            f.write_text(blocks)
            args+=["-b",str(f)]
        if extra: args+=extra
        self.out=self.stdout.open("wb")
        self.err=self.stderr.open("wb")
        self.p=subprocess.Popen(args,stdout=self.out,stderr=self.err)
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            if self.p.poll() is not None: raise RuntimeError(f"proxy exited {self.p.returncode}: {self.stderr.read_text(errors='replace')}")
            data=self.stderr.read_text(errors="replace")
            if "listening on " in data:
                time.sleep(.04)
                return
            time.sleep(.02)
        raise RuntimeError("proxy did not print 'listening on' within 5 s: "+self.stderr.read_text(errors="replace"))
    def logs(self):
        return self.stdout.read_text(errors="replace").splitlines()
    def close(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try: self.p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        self.out.close()
        self.err.close()
        self.tmp.cleanup()
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]
def udp(port,data,addr="127.0.0.1",timeout=1.5,family=socket.AF_INET):
    with socket.socket(family,socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(data,(addr,port))
        try: return s.recvfrom(DNS_MAX)[0]
        except socket.timeout: return None
def recv_exact(s,n):
    out=b""
    while len(out)<n:
        part=s.recv(n-len(out))
        if not part: raise EOFError("closed")
        out+=part
    return out
def tcp(port,data,addr="127.0.0.1",timeout=2,family=socket.AF_INET,segments=None):
    with socket.socket(family,socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((addr,port))
        frame=u16(len(data))+data
        if segments:
            p=0
            for size in segments:
                if p>=len(frame): break
                s.sendall(frame[p:p+size])
                p+=size
                time.sleep(.01)
            s.sendall(frame[p:])
        else: s.sendall(frame)
        try:
            length=struct.unpack("!H",recv_exact(s,2))[0]
            return recv_exact(s,length)
        except (EOFError,socket.timeout,ConnectionResetError): return None
def cli(*args,timeout=2):
    try: return subprocess.run([BINARY,*args],capture_output=True,timeout=timeout)
    except subprocess.TimeoutExpired: return None

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state=State()
        cls.http=ThreadingHTTPServer(("127.0.0.1",0),MockHandler)
        cls.http.state=cls.state
        cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True)
        cls.thread.start()
        cls.url=f"http://127.0.0.1:{cls.http.server_port}/dns-query"
    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()
        cls.thread.join(timeout=2)
    def setUp(self):
        self.state.configure(mode="normal",delay=0,rcode=0,opts=False,big=0,raw=b"")
        with self.state.lock: self.state.requests.clear()
        self.proxy=None
    def tearDown(self):
        if self.proxy: self.proxy.close()
    def start(self,**kwargs):
        self.proxy=Proxy(self.url,**kwargs)
    def send(self,q,transport="udp",timeout=2,addr="127.0.0.1",family=socket.AF_INET):
        return (udp(self.proxy.port,q,addr,timeout,family) if transport=="udp" else tcp(self.proxy.port,q,addr,timeout,family))
    def requests(self): return self.state.snapshot()
    def assert_forward(self,q,r,rcode=0,request_count=1,allow_truncation=False):
        self.assertIsNotNone(r,"missing DNS response")
        h,qs,secs=parse_dns(r)
        self.assertEqual(h[0],header(q)[0],"client DNS ID changed")
        self.assertEqual(h[1]&15,rcode)
        self.assertEqual(len(qs),1)
        self.assertEqual(qs[0],parse_dns(q)[1][0])
        self.assertEqual(len(self.requests()),request_count,"wrong number of upstream requests")
        path,headers,body,_=self.requests()[-1]
        self.assertEqual(path,"/dns-query")
        self.assertEqual(headers.get("Content-Type"),"application/dns-message")
        self.assertEqual(headers.get("Accept"),"application/dns-message")
        self.assertEqual(body[2:],q[2:],"forwarded query modified beyond ID")
        upstream=reply(body,rcode=self.state.rcode,large=self.state.big,with_opt=self.state.opts) if self.state.mode=="normal" else self.state.raw
        expected=u16(header(q)[0])+upstream[2:]
        if not allow_truncation: self.assertEqual(r,expected,"forwarded DNS reply changed beyond ID")
        return h,secs
    def assert_built(self,q,r,rcode,qd=1,opt=False):
        self.assertIsNotNone(r,"missing DNS response")
        h,qs,secs=parse_dns(r)
        qh=header(q)
        self.assertEqual(h[0],qh[0])
        self.assertEqual(h[1]&0x8000,0x8000)
        self.assertEqual(h[1]&0x7800,qh[1]&0x7800)
        self.assertEqual(h[1]&0x0100,qh[1]&0x0100)
        self.assertEqual(h[1]&0x0010,qh[1]&0x0010)
        self.assertEqual(h[1]&0x0400,0)
        self.assertEqual(h[1]&0x0080,0x0080)
        self.assertEqual(h[1]&0x0060,0)
        self.assertEqual(h[1]&15,rcode)
        self.assertEqual(h[2],qd)
        if qd: self.assertEqual(qs[0],parse_dns(q)[1][0])
        self.assertEqual(len(secs[0]),0)
        self.assertEqual(len(secs[1]),0)
        self.assertEqual(len(secs[2]),1 if opt else 0)
        if opt:
            t,sz,ttl,data,_=secs[2][0]
            self.assertEqual(t,41)
            self.assertGreaterEqual(sz,1232)
            self.assertEqual(ttl,0)
            self.assertEqual(data,b"")
        return h
    def test_cli(self):
        for args,code in [
            ([],64),(["-p","5300"],64),(["-u","not-url"],64),
            (["-u","ftp://example.org"],64),
            (["-u",self.url,"-p","0"],64),
            (["-u",self.url,"-p","65536"],64),
            (["-u",self.url,"-p","abc"],64),
            (["-u",self.url,"-w","0"],64),
            (["-u",self.url,"-w","3601"],64),
            (["-u",self.url,"-w","1.5"],64),
            (["-u",self.url,"-a","localhost"],64),
            (["-u",self.url,"-a","[::1]"],64),
            (["-u",self.url,"-a","999.0.0.1"],64),
            (["-u",self.url,"-p","5300","-p","5301"],64),
            (["-u",self.url,"-w","2","-w","3"],64),
            (["-u",self.url,"-a","127.0.0.1","-a","::1"],64),
            (["-u",self.url,"-u",self.url],64),
            (["-h","-u","invalid"],0),
            (["--help"],0),
            (["-u",self.url,"--help","-p","0"],0),
        ]:
            with self.subTest(args=args):
                p=cli(*args)
                self.assertIsNotNone(p,"CLI hung")
                self.assertEqual(p.returncode,code,p.stderr.decode(errors="replace"))
                if code: self.assertTrue(p.stderr,"missing CLI error on stderr")
                else: self.assertTrue(p.stdout,"missing help text")
    def test_forward(self):
        self.start()
        cases=[
            ("udp","example.org.",1,1,0x1234,0x0100),
            ("tcp","example.org.",1,1,0xabcd,0x0100),
            ("udp","EXAMPLE.ORG.",1,1,0x0000,0x0100),
            ("tcp","MiXeD.ExAmPlE.",1,1,0xffff,0x0100),
            ("udp","a.b.c.example.org.",1,1,0x2222,0),
            ("tcp","example.org.",1,1,0x3333,0),
            ("udp",".",1,1,0x4444,0x0100),
            ("tcp","example.org.",65,1,0x5555,0x0100),
            ("udp","example.org.",255,1,0x6666,0x0100),
            ("tcp","example.org.",28,1,0x7777,0x0100),
            ("udp","example.org.",1,1,0x8888,0x0110),
            ("tcp","example.org.",1,1,0x9999,0x0110),
            ("udp","example.org.",1,1,0xaaaa,0x0520),
            ("tcp","example.org.",1,1,0xbbbb,0x0300),
        ]
        for transport,name,typ,cls,ident,flags in cases:
            with self.subTest(transport=transport,name=name,typ=typ,ident=ident,flags=flags):
                q=question(name,typ,cls,ident,flags)
                before=len(self.requests())
                r=self.send(q,transport)
                self.assert_forward(q,r,request_count=before+1)
    def test_forward_rcodes(self):
        self.start()
        for transport,rcode in [("udp",3),("tcp",3),("udp",2),("tcp",5),("udp",4)]:
            with self.subTest(transport=transport,rcode=rcode):
                self.state.configure(rcode=rcode)
                q=question(ident=0x1000+rcode)
                before=len(self.requests())
                self.assert_forward(q,self.send(q,transport),rcode,request_count=before+1)
    def test_forward_opt_and_ttl(self):
        self.start()
        for transport,edns in [("udp",None),("tcp",None),("udp",1232),("tcp",1232)]:
            with self.subTest(transport=transport,edns=edns):
                self.state.configure(opts=True)
                q=question(edns=edns)
                before=len(self.requests())
                self.assert_forward(q,self.send(q,transport),request_count=before+1)
    def test_forward_duplicate_id(self):
        self.start()
        self.state.configure(delay=.15)
        q1=question("one.example.",ident=0x7777)
        q2=question("two.example.",ident=0x7777)
        results=[None,None]
        threads=[threading.Thread(target=lambda i,q: results.__setitem__(i,self.send(q,"udp",3)),args=(i,q)) for i,q in enumerate((q1,q2))]
        for t in threads:t.start()
        for t in threads:t.join(4)
        self.assertEqual(len(self.requests()),2)
        for q,r in zip((q1,q2),results):
            self.assertIsNotNone(r)
            self.assertEqual(parse_dns(r)[1],parse_dns(q)[1])
            self.assertEqual(header(r)[0],0x7777)
    def test_blocklist(self):
        self.start(blocks="# comments\r\nads.example.com\r\n0.0.0.0 tracker.example.net telemetry.example.net\r\nBlOcKeD.ExAmPlE.\r\nlocalhost ip6-localhost local\r\n")
        cases=[
            ("ads.example.com.",1,"udp",True),
            ("WWW.ads.example.com.",28,"udp",True),
            ("x.y.ads.example.com.",255,"tcp",True),
            ("tracker.example.net.",1,"udp",True),
            ("telemetry.example.net.",15,"tcp",True),
            ("blocked.example.",65,"udp",True),
            ("a.BLOCKED.EXAMPLE.",1,"tcp",True),
            ("notads.example.com.",1,"udp",False),
            ("ads.example.com.org.",1,"tcp",False),
            ("example.com.",1,"udp",False),
            ("localhost.",1,"udp",False),
            ("ip6-localhost.",1,"tcp",False),
            ("local.",1,"udp",False),
            ("another.example.",1,"udp",False),
        ]
        for name,typ,transport,blocked in cases:
            with self.subTest(name=name,typ=typ,transport=transport):
                q=question(name,typ)
                before=len(self.requests())
                r=self.send(q,transport)
                if blocked:
                    self.assert_built(q,r,3)
                    self.assertEqual(len(self.requests()),before,"blocked name reached upstream")
                else:
                    self.assert_forward(q,r,request_count=before+1)
    def test_blocklist_errors(self):
        bad=[
            "ads.example.com\nbad!name\n",
            "ads.example.com\nbad..name\n",
            "ads.example.com\nx"*0+"a"*64+".com\n",
            "ads.example.com\nfoo/\n",
            "ads.example.com\nfoo/bar\n",
        ]
        for content in bad:
            with self.subTest(content=content[-40:]):
                with tempfile.TemporaryDirectory() as d:
                    f=Path(d)/"bad.txt"
                    f.write_text(content)
                    port=free_port()
                    p=cli("-u",self.url,"-p",str(port),"-b",str(f))
                    self.assertIsNotNone(p)
                    self.assertEqual(p.returncode,78,p.stderr.decode(errors="replace"))
                    self.assertRegex(p.stderr.decode(errors="replace"),r":\d+:")
        with tempfile.TemporaryDirectory() as d:
            missing=Path(d)/"missing.txt"
            p=cli("-u",self.url,"-p",str(free_port()),"-b",str(missing))
            self.assertIsNotNone(p)
            self.assertEqual(p.returncode,78)
    def test_validation(self):
        self.start()
        base=question()
        qe=12+len(encode_name("example.org."))+4
        cases=[]
        def mutate(name,body,code,qd):
            cases.append((name,body,code,qd))
        mutate("opcode",base[:2]+u16(0x0900)+base[4:],4,0)
        mutate("qdcount0",base[:4]+u16(0)+base[6:],1,0)
        mutate("qdcount2",base[:4]+u16(2)+base[6:],1,0)
        mutate("qdcount65535",base[:4]+u16(65535)+base[6:],1,0)
        mutate("label64",base[:12]+b"\x40"+base[13:],1,0)
        mutate("label128",base[:12]+b"\x80"+base[13:],1,0)
        mutate("label191",base[:12]+b"\xbf"+base[13:],1,0)
        mutate("pointer",base[:12]+b"\xc0\x0c"+base[qe-4:],1,0)
        mutate("missing_qtype",base[:-4],1,0)
        mutate("missing_qclass",base[:-2],1,0)
        mutate("qclassCH",base[:-2]+u16(3),4,1)
        mutate("qclassANY",base[:-2]+u16(255),4,1)
        mutate("axfr",base[:-4]+u16(252)+base[-2:],5,1)
        mutate("ixfr",base[:-4]+u16(251)+base[-2:],5,1)
        # Additional-section parsing and OPT validation
        mutate("arcount_without_rr",base[:10]+u16(1)+base[12:],1,1)
        opt=b"\0"+struct.pack("!HHIH",41,1232,0,0)
        mutate("two_opts",base[:10]+u16(2)+base[12:]+opt+opt,1,1)
        mutate("opt_nonroot",base[:10]+u16(1)+base[12:]+encode_name("bad.")+struct.pack("!HHIH",41,1232,0,0),1,1)
        mutate("opt_in_answer",base[:6]+u16(1)+base[8:]+opt,1,1)
        mutate("truncated_rr",base[:10]+u16(1)+base[12:]+b"\xc0",1,1)
        mutate("opt_rdata_overrun",base[:10]+u16(1)+base[12:]+b"\0"+struct.pack("!HHIH",41,1232,0,5),1,1)
        mutate("normal_tc_flag",base[:2]+u16(0x0300)+base[4:],None,1)
        mutate("normal_aa_ra_ad_z",base[:2]+u16(0x07e0)+base[4:],None,1)
        for name,raw,rcode,qd in cases:
            for transport in ("udp","tcp"):
                with self.subTest(name=name,transport=transport):
                    before=len(self.requests())
                    r=self.send(raw,transport)
                    if rcode is None:
                        self.assert_forward(raw,r,request_count=before+1)
                    else:
                        self.assertIsNotNone(r)
                        h,_,_=parse_dns(r)
                        self.assertEqual(h[0],header(raw)[0])
                        self.assertEqual(h[1]&15,rcode)
                        self.assertEqual(h[2],qd)
                        self.assertEqual(h[1]&0x8000,0x8000)
                        self.assertEqual(h[1]&0x0080,0x0080)
                        self.assertEqual(len(self.requests()),before)
    def test_dropped(self):
        self.start()
        for raw in [b"",b"\x00",b"\x00"*4,b"\x00"*11,question(flags=0x8100)]:
            with self.subTest(raw=raw[:12]):
                before=len(self.requests())
                self.assertIsNone(self.send(raw,"udp",.25))
                self.assertEqual(len(self.requests()),before)
        for raw in [b"\x00"*11,question(flags=0x8100)]:
            with self.subTest(tcp_raw=raw[:12]):
                before=len(self.requests())
                self.assertIsNone(self.send(raw,"tcp",.5))
                self.assertEqual(len(self.requests()),before)
    def test_edns_built(self):
        self.start(blocks="ads.example.\n")
        for transport in ("udp","tcp"):
            for size in (512,1232,4096):
                with self.subTest(transport=transport,size=size):
                    q=question("ads.example.",edns=size)
                    before=len(self.requests())
                    r=self.send(q,transport)
                    self.assert_built(q,r,3,opt=True)
                    self.assertEqual(len(self.requests()),before)
        q=question("ads.example.")
        self.assert_built(q,self.send(q),3,opt=False)
    def test_http_errors(self):
        self.start()
        for mode in ("error","invalid","redirect"):
            for transport in ("udp","tcp"):
                with self.subTest(mode=mode,transport=transport):
                    self.state.configure(mode=mode)
                    q=question()
                    before=len(self.requests())
                    r=self.send(q,transport)
                    self.assert_built(q,r,2)
                    self.assertEqual(len(self.requests()),before+1)
    def test_upstream_timeout(self):
        self.proxy=Proxy(self.url,timeout=1)
        self.state.configure(delay=2.5)
        for transport in ("udp","tcp"):
            with self.subTest(transport=transport):
                q=question()
                t=time.monotonic()
                r=self.send(q,transport,3)
                elapsed=time.monotonic()-t
                self.assert_built(q,r,2)
                self.assertGreaterEqual(elapsed,.7)
                self.assertLess(elapsed,2.1)
    def test_tcp_frames(self):
        self.start()
        for segments in ([1,1,1,2,3,5],[2,1,1,1],[3,2,2,2]):
            with self.subTest(segments=segments):
                q=question()
                before=len(self.requests())
                r=tcp(self.proxy.port,q,segments=segments)
                self.assert_forward(q,r,request_count=before+1)
        with socket.create_connection(("127.0.0.1",self.proxy.port),timeout=2) as s:
            s.settimeout(2)
            qs=[question("one.example.",ident=0x1001),question("two.example.",ident=0x1002)]
            for q in qs: s.sendall(u16(len(q))+q)
            seen=[]
            for _ in qs:
                n=struct.unpack("!H",recv_exact(s,2))[0]
                seen.append(recv_exact(s,n))
            self.assertCountEqual([header(x)[0] for x in seen],[0x1001,0x1002])
            self.assertEqual(len(self.requests()),len(qs)+3)
    def test_tcp_drop_closes(self):
        self.start()
        with socket.create_connection(("127.0.0.1",self.proxy.port),timeout=2) as s:
            s.settimeout(2)
            s.sendall(u16(11)+b"\0"*11)
            self.assertEqual(s.recv(1),b"")
    def test_ipv6(self):
        try:
            with socket.socket(socket.AF_INET6,socket.SOCK_STREAM) as s: s.bind(("::1",0))
        except OSError: self.skipTest("IPv6 loopback unavailable")
        self.proxy=Proxy(self.url,address="::1")
        for transport in ("udp","tcp"):
            with self.subTest(transport=transport):
                q=question()
                before=len(self.requests())
                self.assert_forward(q,self.send(q,transport,addr="::1",family=socket.AF_INET6),request_count=before+1)
        # -a ::1 must not serve IPv4
        self.assertIsNone(udp(self.proxy.port,question(),timeout=.2))
    def test_default_dual_stack(self):
        try:
            with socket.socket(socket.AF_INET6,socket.SOCK_STREAM) as s:s.bind(("::1",0))
        except OSError:self.skipTest("IPv6 unavailable")
        self.proxy=Proxy(self.url,default_address=True)
        for family,addr in [(socket.AF_INET,"127.0.0.1"),(socket.AF_INET6,"::1")]:
            for transport in ("udp","tcp"):
                with self.subTest(family=family,transport=transport):
                    q=question()
                    before=len(self.requests())
                    self.assert_forward(q,self.send(q,transport,addr=addr,family=family),request_count=before+1)
    def test_bind_conflict(self):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as occupied:
            occupied.bind(("127.0.0.1",0))
            port=occupied.getsockname()[1]
            p=cli("-u",self.url,"-a","127.0.0.1","-p",str(port))
            self.assertIsNotNone(p)
            self.assertEqual(p.returncode,69,p.stderr.decode(errors="replace"))
    def test_logs(self):
        self.start(blocks="ads.example.\n")
        scenarios=[("ads.example.",3,"blocked","NXDOMAIN"),
                   ("example.org.",0,"forwarded","NOERROR")]
        for name,code,verdict,rcode in scenarios:
            q=question(name)
            r=self.send(q)
            self.assertEqual(header(r)[1]&15,code)
        raw=question(flags=0x8100)
        self.assertIsNone(self.send(raw,timeout=.3))
        deadline=time.monotonic()+1
        while time.monotonic()<deadline and len(self.proxy.logs())<3:time.sleep(.02)
        logs=self.proxy.logs()
        self.assertEqual(len(logs),3,logs)
        for line in logs:self.assertRegex(line,LOG_RE)
        self.assertTrue(any(" ads.example. A blocked NXDOMAIN" in line for line in logs))
        self.assertTrue(any(" example.org. A forwarded NOERROR" in line for line in logs))
        self.assertTrue(any(line.endswith(" dropped -") for line in logs))
    def test_no_cache(self):
        self.start()
        q=question("repeat.example.")
        for i in range(3):
            self.assert_forward(q,self.send(q),request_count=i+1)
    def test_invalid_precedence(self):
        self.start()
        q=bytearray(question("example.org.",cls=3))
        q[2:4]=u16(0x0900)  # OPCODE error wins over QCLASS error
        r=self.send(bytes(q))
        self.assertEqual(header(r)[1]&15,4)
        q[2:4]=u16(0x8900)  # QR=1 wins over OPCODE error
        self.assertIsNone(self.send(bytes(q),timeout=.25))
        self.assertEqual(len(self.requests()),0)
    def test_tcp_idle_timeout(self):
        self.start()
        with socket.create_connection(("127.0.0.1",self.proxy.port),timeout=2) as s:
            s.settimeout(16)
            started=time.monotonic()
            self.assertEqual(s.recv(1),b"")
            elapsed=time.monotonic()-started
            self.assertGreaterEqual(elapsed,9)
            self.assertLessEqual(elapsed,15)
    def test_edns_nonzero_version_accepted(self):
        self.start(blocks="ads.example.\n")
        q=bytearray(question("ads.example.",edns=512))
        q[-6:-2]=struct.pack("!I",0x00010000) # EDNS version 1, accepted and normalized
        r=self.send(bytes(q))
        self.assert_built(bytes(q),r,3,opt=True)
        self.assertEqual(len(self.requests()),0)
    def test_sigterm(self):
        self.start()
        p=self.proxy.p
        t=time.monotonic()
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(timeout=2),0)
        self.assertLess(time.monotonic()-t,2)
    def test_sigint(self):
        self.start()
        p=self.proxy.p
        p.send_signal(signal.SIGINT)
        self.assertEqual(p.wait(timeout=2),0)
    def test_concurrent_forwarding(self):
        self.start(blocks="ads.example.\n",timeout=6)
        self.state.configure(delay=3)
        n=10
        results=[None]*n
        start=threading.Event()
        def worker(i):
            start.wait()
            q=question(f"parallel{i}.example.",ident=1000+i)
            results[i]=(q,self.send(q,"udp",5))
        threads=[threading.Thread(target=worker,args=(i,)) for i in range(n)]
        for t in threads:t.start()
        t0=time.monotonic()
        start.set()
        deadline=time.monotonic()+1
        while len(self.requests())<n and time.monotonic()<deadline:time.sleep(.01)
        q=question("ads.example.")
        local_start=time.monotonic()
        self.assert_built(q,self.send(q,"udp",1),3)
        self.assertLess(time.monotonic()-local_start,.2,"blocked response delayed by upstream")
        for t in threads:t.join(5)
        self.assertLess(time.monotonic()-t0,5)
        self.assertEqual(len(self.requests()),n)
        for q,r in results:
            self.assertIsNotNone(r)
            self.assertEqual(header(q)[0],header(r)[0])
            self.assertEqual(header(r)[1]&15,0)

    def wait_logs(self,n,timeout=2):
            deadline=time.monotonic()+timeout
            while time.monotonic()<deadline:
                lines=self.proxy.logs()
                if len(lines)>=n:return lines
                time.sleep(.02)
            return self.proxy.logs()
    def assert_log(self,line,name,typ,verdict,rcode):
            fields=line.split(' ')
            self.assertEqual(len(fields),6,line)
            timestamp,client,qname,qtype,v,rc=fields
            self.assertRegex(timestamp,r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d)$')
            datetime.datetime.fromisoformat(timestamp.replace('Z','+00:00'))
            self.assertRegex(client,r'^127\.0\.0\.1:\d+$')
            self.assertEqual((qname,qtype,v,rc),(name,typ,verdict,rcode))
    def test_log_blocked_exact(self):
            self.start(blocks='ads.example.\n')
            q=question('ADS.EXAMPLE.',typ=1)
            self.assertEqual(header(self.send(q))[1]&15,3)
            self.assert_log(self.wait_logs(1)[0],'ads.example.','A','blocked','NXDOMAIN')
    def test_log_forwarded_nxdomain(self):
            self.start()
            self.state.configure(rcode=3)
            q=question('MiXeD.Example.',typ=28)
            self.assertEqual(header(self.send(q))[1]&15,3)
            self.assert_log(self.wait_logs(1)[0],'mixed.example.','AAAA','forwarded','NXDOMAIN')
    def test_log_invalid_notimp(self):
            self.start()
            q=question('invalid.example.',cls=3)
            self.assertEqual(header(self.send(q))[1]&15,4)
            self.assert_log(self.wait_logs(1)[0],'invalid.example.','A','invalid','NOTIMP')
    def test_log_invalid_formerr_unparsed(self):
            self.start()
            q=bytearray(question());q[12]=0x80
            self.assertEqual(header(self.send(bytes(q)))[1]&15,1)
            self.assert_log(self.wait_logs(1)[0],'-','-','invalid','FORMERR')
    def test_log_unknown_type(self):
            self.start(blocks='ads.example.\n')
            q=question('ads.example.',typ=65400)
            self.assertEqual(header(self.send(q))[1]&15,3)
            self.assert_log(self.wait_logs(1)[0],'ads.example.','TYPE65400','blocked','NXDOMAIN')
    def test_log_root_name(self):
            self.start(blocks='ads.example.\n')
            q=question('.',typ=1)
            self.assertIsNotNone(self.send(q))
            self.assert_log(self.wait_logs(1)[0],'.','A','forwarded','NOERROR')
    def test_log_timeout(self):
            self.start(timeout=1)
            self.state.configure(delay=2.5)
            q=question('timeout.example.')
            self.assertEqual(header(self.send(q,timeout=3))[1]&15,2)
            self.assert_log(self.wait_logs(1,3)[0],'timeout.example.','A','forwarded','SERVFAIL')
    def test_log_dropped_short(self):
            self.start()
            self.assertIsNone(self.send(b'\0'*11,timeout=.3))
            self.assert_log(self.wait_logs(1)[0],'-','-','dropped','-')
    def test_log_dropped_qr(self):
            self.start()
            self.assertIsNone(self.send(question(flags=0x8100),timeout=.3))
            self.assert_log(self.wait_logs(1)[0],'-','-','dropped','-')
    def test_log_concurrent_atomic(self):
            self.start(blocks='ads.example.\n')
            n=32
            qs=[question(f'{i}.ads.example.',ident=i) for i in range(n)]
            responses=[None]*n
            def worker(i):responses[i]=self.send(qs[i],timeout=3)
            threads=[threading.Thread(target=worker,args=(i,)) for i in range(n)]
            for th in threads:th.start()
            for th in threads:th.join(4)
            self.assertTrue(all(r is not None and (header(r)[1]&15)==3 for r in responses))
            lines=self.wait_logs(n,3)
            self.assertEqual(len(lines),n,lines)
            found=set()
            for line in lines:
                fields=line.split(' ')
                self.assertEqual(len(fields),6,line)
                self.assertEqual(fields[3:],["A","blocked","NXDOMAIN"])
                found.add(fields[2])
            self.assertEqual(found,{f'{i}.ads.example.' for i in range(n)})
    def test_log_escaped_semicolon(self):
            self.start(blocks='ads.example.\n')
            q=question('x;z.example.')
            self.assertIsNotNone(self.send(q))
            line=self.wait_logs(1)[0]
            self.assertEqual(len(line.split(' ')),6,line)
            self.assertIn(r'x\;z.example.',line)
    def test_log_escaped_nonprintable(self):
            self.start()
            q=question('a.example.')
            q=q[:13]+b'\x01'+q[14:] # replace first label's first byte with 0x01
            self.assertIsNotNone(self.send(q))
            line=self.wait_logs(1)[0]
            self.assertIn(r'\001.example.',line)
    def test_log_ipv6(self):
            try:
                with socket.socket(socket.AF_INET6) as s:s.bind(('::1',0))
            except OSError:self.skipTest('IPv6 unavailable')
            self.proxy=Proxy(self.url,address='::1',blocks='ads.example.\n')
            q=question('ads.example.')
            r=udp(self.proxy.port,q,addr='::1',family=socket.AF_INET6)
            self.assertIsNotNone(r)
            line=self.wait_logs(1)[0]
            self.assertRegex(line,r'\s\[[0-9a-f:]+\]:\d+ ads\.example\. A blocked NXDOMAIN$')
    def test_log_stdout_silent_before_query(self):
            self.start()
            self.assertEqual(self.proxy.logs(),[])
    def test_large_forward_udp_without_edns_truncates(self):
            self.start()
            self.state.configure(big=60)
            q=question()
            r=self.send(q)
            self.assertIsNotNone(r)
            self.assertLessEqual(len(r),512)
            h=header(r)
            self.assertEqual(h[0],header(q)[0])
            self.assertTrue(h[1]&0x0200,'TC flag absent')
            self.assertEqual(h[3:5],(0,0))
            self.assertEqual(parse_dns(r)[1],[parse_dns(q)[1][0]])
    def test_large_forward_tcp_not_truncated(self):
            self.start()
            self.state.configure(big=60)
            q=question()
            r=self.send(q,'tcp')
            self.assertIsNotNone(r)
            self.assertGreater(len(r),512)
            self.assertEqual(header(r)[3],60)
            self.assertFalse(header(r)[1]&0x0200)
            self.assertEqual(len(parse_dns(r)[2][0]),60)
    def test_large_forward_udp_with_edns_1232(self):
            self.start()
            self.state.configure(big=90)
            q=question(edns=1232)
            r=self.send(q)
            self.assertIsNotNone(r)
            self.assertLessEqual(len(r),1232)
            self.assertTrue(header(r)[1]&0x0200)
            self.assertEqual(header(r)[3:5],(0,0))
            self.assertEqual(parse_dns(r)[1],[parse_dns(q)[1][0]])
    def test_large_forward_udp_with_edns_512(self):
            self.start()
            self.state.configure(big=60)
            q=question(edns=512)
            r=self.send(q)
            self.assertIsNotNone(r)
            self.assertLessEqual(len(r),512)
            self.assertTrue(header(r)[1]&0x0200)
    def test_upstream_bad_qr(self):
            self._invalid_upstream(lambda b: b[:2]+u16(header(b)[1]&~0x8000)+b[4:])
    def test_upstream_bad_opcode(self):
            self._invalid_upstream(lambda b: b[:2]+u16(header(b)[1]|0x0800)+b[4:])
    def test_upstream_bad_qdcount(self):
            self._invalid_upstream(lambda b: b[:4]+u16(0)+b[6:])
    def test_upstream_wrong_qtype(self):
            def change(b):
                p=12+len(encode_name('example.org.'))
                return b[:p]+u16(28)+b[p+2:]
            self._invalid_upstream(change)
    def test_upstream_wrong_qclass(self):
            def change(b):
                p=12+len(encode_name('example.org.'))+2
                return b[:p]+u16(3)+b[p+2:]
            self._invalid_upstream(change)
    def test_upstream_wrong_qname(self):
            def change(b):
                return b[:13]+b'X'+b[14:]
            self._invalid_upstream(change)
    def test_upstream_too_short(self):
            self._invalid_upstream(lambda b:b[:11])
    def test_upstream_truncated_answer(self):
            self._invalid_upstream(lambda b:b[:-2])
    def _invalid_upstream(self,modify):
            self.start()
            q=question()
            self.state.configure(mode='raw',raw=modify(reply(q)))
            before=len(self.requests())
            r=self.send(q)
            self.assertIsNotNone(r)
            self.assertEqual(header(r)[1]&15,2)
            self.assertEqual(len(self.requests()),before+1)
    def test_inflight_sigterm(self):
            self.start(timeout=8)
            self.state.configure(delay=5)
            q=question('inflight.example.')
            received=[None]
            th=threading.Thread(target=lambda:received.__setitem__(0,self.send(q,timeout=4)))
            th.start()
            deadline=time.monotonic()+2
            while not self.requests() and time.monotonic()<deadline:time.sleep(.01)
            self.assertTrue(self.requests(),'upstream request never started')
            self.proxy.p.send_signal(signal.SIGTERM)
            self.assertEqual(self.proxy.p.wait(timeout=2),0)
            th.join(4)
            self.assertIsNotNone(received[0],'in-flight query received no SERVFAIL')
            self.assertEqual(header(received[0])[1]&15,2)
            lines=self.wait_logs(1)
            self.assertEqual(len(lines),1)
            self.assertIn(' forwarded SERVFAIL',lines[0])
    def test_large_blocklist_startup(self):
            entries=''.join(f'entry{i}.example.\n' for i in range(200000))
            started=time.monotonic()
            self.start(blocks=entries)
            self.assertLess(time.monotonic()-started,5,'startup exceeded 5s')
            q=question('entry199999.example.')
            self.assertEqual(header(self.send(q))[1]&15,3)
            self.assertEqual(len(self.requests()),0)
    def test_tcp_idle_does_not_block_udp(self):
            self.start(blocks='ads.example.\n')
            with socket.create_connection(('127.0.0.1',self.proxy.port),timeout=2):
                started=time.monotonic()
                r=self.send(question('ads.example.'),timeout=1)
                self.assertIsNotNone(r)
                self.assertEqual(header(r)[1]&15,3)
                self.assertLess(time.monotonic()-started,.5)
    def test_tcp_incomplete_frame_no_log(self):
            self.start()
            with socket.create_connection(('127.0.0.1',self.proxy.port),timeout=2) as s:
                s.sendall(u16(100)+b'\x00'*8)
            time.sleep(.15)
            self.assertEqual(self.proxy.logs(),[])
            self.assertEqual(self.requests(),[])
    def test_tcp_zero_length_frame_closes(self):
            self.start()
            with socket.create_connection(('127.0.0.1',self.proxy.port),timeout=2) as s:
                s.settimeout(2)
                s.sendall(b'\x00\x00')
                self.assertEqual(s.recv(1),b'')
    def test_http_unreachable_servfail(self):
            port=free_port()
            self.proxy=Proxy(f'http://127.0.0.1:{port}/dns-query',timeout=1)
            q=question()
            r=self.send(q,timeout=3)
            self.assertIsNotNone(r)
            self.assertEqual(header(r)[1]&15,2)
    def test_http_unresolvable_servfail(self):
            self.proxy=Proxy('http://does-not-exist.invalid/dns-query',timeout=2)
            q=question()
            r=self.send(q,timeout=4)
            self.assertIsNotNone(r)
            self.assertEqual(header(r)[1]&15,2)

def make_dynamic_tests():
    # Each dynamically generated method is an independently reported unittest case.
    def cli_case(args,expected):
        def run(self):
            p=cli(*args)
            self.assertIsNotNone(p,"CLI hung")
            self.assertEqual(p.returncode,expected,p.stderr.decode(errors="replace"))
        return run
    specs=[
        (["-u","bad"],64),(["-u","ftp://bad"],64),
        (["-u","http://localhost","-p","0"],64),
        (["-u","http://localhost","-p","65536"],64),
        (["-u","http://localhost","-w","0"],64),
        (["-u","http://localhost","-w","3601"],64),
        (["-u","http://localhost","-a","hostname"],64),
        (["-h","-u","bad"],0),(["--help"],0),
    ]
    for i,(args,expected) in enumerate(specs,1):
        setattr(Tests,f"test_90_cli_{i:02d}",cli_case(args,expected))
    def forward_case(transport,name,typ,ident,flags):
        def run(self):
            self.start()
            q=question(name,typ,ident=ident,flags=flags)
            self.assert_forward(q,self.send(q,transport))
        return run
    forward_cases=[
        ("udp","example.org.",1,0,0x0100),
        ("tcp","example.org.",1,65535,0x0100),
        ("udp","UPPER.EXAMPLE.",1,123,0x0100),
        ("tcp","mixed.Example.",1,456,0x0100),
        ("udp","example.org.",65,789,0x0100),
        ("tcp","example.org.",255,321,0x0100),
        ("udp","example.org.",28,654,0),
        ("tcp","example.org.",15,987,0),
        ("udp",".",1,101,0x0100),
        ("tcp","deep.a.b.example.",1,102,0x0100),
        ("udp","example.org.",1,103,0x0110),
        ("tcp","example.org.",1,104,0x0110),
    ]
    for i,args in enumerate(forward_cases,1):
        setattr(Tests,f"test_91_forward_{i:02d}",forward_case(*args))
    def block_case(name,transport,blocked):
        def run(self):
            self.start(blocks="ads.example.\n0.0.0.0 tracker.example. telemetry.example.\n")
            q=question(name)
            before=len(self.requests())
            r=self.send(q,transport)
            if blocked:
                self.assert_built(q,r,3)
                self.assertEqual(len(self.requests()),before)
            else:self.assert_forward(q,r,request_count=before+1)
        return run
    block_cases=[
        ("ads.example.","udp",True),("ads.example.","tcp",True),
        ("a.ads.example.","udp",True),("a.b.ads.example.","tcp",True),
        ("tracker.example.","udp",True),("telemetry.example.","tcp",True),
        ("notads.example.","udp",False),("ads.example.org.","tcp",False),
        ("example.","udp",False),("xtracker.example.","tcp",False),
    ]
    for i,args in enumerate(block_cases,1):
        setattr(Tests,f"test_92_block_{i:02d}",block_case(*args))
    def http_case(mode,transport):
        def run(self):
            self.start()
            self.state.configure(mode=mode)
            q=question()
            before=len(self.requests())
            self.assert_built(q,self.send(q,transport),2)
            self.assertEqual(len(self.requests()),before+1)
        return run
    for i,(mode,transport) in enumerate([(m,t) for m in ("error","invalid","redirect") for t in ("udp","tcp")],1):
        setattr(Tests,f"test_93_http_{i:02d}",http_case(mode,transport))
    def malformed_case(raw,transport,rcode,qd):
        def run(self):
            self.start()
            before=len(self.requests())
            r=self.send(raw,transport)
            self.assertIsNotNone(r)
            h=header(r)
            self.assertEqual(h[1]&15,rcode)
            self.assertEqual(h[2],qd)
            self.assertEqual(len(self.requests()),before)
        return run
    base=question()
    malformed=[
        (base[:2]+u16(0x0900)+base[4:],4,0),
        (base[:4]+u16(0)+base[6:],1,0),
        (base[:4]+u16(2)+base[6:],1,0),
        (base[:12]+b"\x40"+base[13:],1,0),
        (base[:12]+b"\xc0\x0c"+base[-4:],1,0),
        (base[:-2]+u16(3),4,1),
        (base[:-2]+u16(255),4,1),
        (base[:-4]+u16(252)+base[-2:],5,1),
        (base[:-4]+u16(251)+base[-2:],5,1),
        (base[:-2],1,0),
    ]
    for i,(raw,rcode,qd) in enumerate(malformed,1):
        setattr(Tests,f"test_94_invalid_{i:02d}",malformed_case(raw,"udp" if i%2 else "tcp",rcode,qd))
make_dynamic_tests()

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",default="./isa-dnsproxy")
    args,rest=parser.parse_known_args()
    BINARY=os.path.abspath(args.binary)
    if not os.path.isfile(BINARY):
        parser.error(f"binary not found: {BINARY}; run make first")
    unittest.main(argv=[__file__,*rest],verbosity=2)
