"""End-to-end check: python3 tests/e2e.py  (needs java, curl, openssl)"""
import base64, gzip, hashlib, http.server, os, socket, ssl, struct, subprocess, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = tempfile.mkdtemp(); HOME = T + "/home"; PORT = 18080
fails = 0
def check(name, ok, detail=""):
    global fails
    fails += not ok
    print(("PASS " if ok else "FAIL ") + name, "" if ok else detail)

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def out(self, b, *h):
        self.send_response(200)
        for k, v in h: self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/ws":
            k = base64.b64encode(hashlib.sha1((self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.wfile.write(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {k}\r\n\r\n".encode())
            h = self.rfile.read(2); m = self.rfile.read(4); d = bytes(c ^ m[i % 4] for i, c in enumerate(self.rfile.read(h[1] & 127)))
            self.wfile.write(bytes([0x81, len(d) + 5]) + b"echo:" + d); self.close_connection = True
        elif self.path == "/chunk":
            self.send_response(200); self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            for p in (b"hello ", b"chunks"): self.wfile.write(b"%x\r\n%s\r\n" % (len(p), p))
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/gzip": self.out(gzip.compress(b"secret-body"), ("Content-Encoding", "gzip"))
        elif self.path == "/close":
            self.wfile.write(b"HTTP/1.0 200 OK\r\n\r\nuntil-close"); self.close_connection = True
        elif self.path == "/big": self.out(b"x" * 30_000_000)
        else: self.out(str(self.headers).encode())
    do_HEAD = do_GET
    def do_POST(self):
        if self.headers.get("Transfer-Encoding"): self.out(b"CHUNKED-UPSTREAM"); return
        b = self.rfile.read(int(self.headers["Content-Length"])); self.out(hashlib.sha256(b).hexdigest().encode())

def serve(tls):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    if tls:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(T + "/c.pem", T + "/k.pem"); s.socket = c.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start(); return s.server_port
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", T + "/k.pem", "-out", T + "/c.pem", "-subj", "/CN=x"], check=True, capture_output=True)
hp, sp = serve(False), serve(True)

def start(*extra):
    p = subprocess.Popen(["java", f"-Dweir.home={HOME}", "-Dfile.encoding=UTF-8", "-Dstdout.encoding=UTF-8", "-jar", ROOT + "/weir.jar", "--headless", "--port", str(PORT), "--project", T + "/p.weir", *extra],
                         stdout=open(T + "/log", "a"), stderr=subprocess.STDOUT)
    for _ in range(100):
        try: socket.create_connection(("127.0.0.1", PORT), 1).close(); return p
        except OSError: time.sleep(.1)
    sys.exit("proxy did not start\n" + open(T + "/log").read())
def curl(*a):
    return subprocess.run(["curl", "-sS", "-m", "30", "--noproxy", "", "-x", f"http://127.0.0.1:{PORT}", "--cacert", T + "/ca.pem", *a], capture_output=True)

p = start()
open(T + "/ca.pem", "wb").write(subprocess.run(["curl", "-s", f"http://127.0.0.1:{PORT}/ca.pem"], capture_output=True).stdout)
r = subprocess.run(["openssl", "x509", "-in", T + "/ca.pem", "-noout", "-ext", "basicConstraints"], capture_output=True, text=True); check("CA parses", "CA:TRUE" in r.stdout, r.stderr)
H_, S_ = f"http://127.0.0.1:{hp}", f"https://localhost:{sp}"
r = curl(H_ + "/a", "-H", "Accept-Encoding: br, gzip"); check("http, encodings limited", b"gzip, deflate" in r.stdout and b"br" not in r.stdout, r)
r = curl(S_ + "/a"); check("https MITM verified by curl", b"Host: localhost" in r.stdout, r)
r = curl(f"https://127.0.0.1:{sp}/a"); check("https IP SAN", b"Host: 127" in r.stdout, r)
r = curl(S_ + "/chunk"); check("chunked", r.stdout == b"hello chunks", r)
r = curl(S_ + "/gzip", "--compressed"); check("gzip", r.stdout == b"secret-body", r)
r = curl(H_ + "/close"); check("close-delimited", r.stdout == b"until-close", r)
r = curl("-I", H_ + "/a"); check("HEAD", b"200" in r.stdout and r.returncode == 0, r)
r = curl(H_ + "/big"); check("30 MB streamed intact", r.stdout == b"x" * 30_000_000, r.stderr)
blob = os.urandom(3_000_000); open(T + "/b", "wb").write(blob); want = hashlib.sha256(blob).hexdigest().encode()
r = curl("--data-binary", "@" + T + "/b", S_ + "/p"); check("binary upload", r.stdout == want, r)
r = curl("--data-binary", "@" + T + "/b", "-H", "Transfer-Encoding: chunked", H_ + "/p"); check("chunked upload", r.stdout == want, r)
r = curl("-w", "%{num_connects}", S_ + "/chunk", S_ + "/chunk"); check("keep-alive reuse", r.stdout == b"hello chunks1hello chunks0", r)
r = curl("http://nope.invalid/"); check("unknown host gives 502 page", b"Host not found" in r.stdout, r)
r = curl("http://weir.local/"); check("landing page", b"weir-ca.cer" in r.stdout, r)
r = curl("--http2", H_ + "/a"); check("h2c upgrade stripped", b"h2c" not in r.stdout and r.returncode == 0, r)
c = socket.create_connection(("127.0.0.1", PORT)); c.settimeout(10)
c.sendall(f"CONNECT 127.0.0.1:{hp} HTTP/1.1\r\n\r\n".encode()); c.recv(1000)
c.sendall(b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n")
b = b""
while b"\r\n\r\n" not in b: b += c.recv(1000)
c.sendall(b"\x81\x82\x01\x02\x03\x04" + bytes([ord("h") ^ 1, ord("i") ^ 2])); d = b""
while len(d) < 9: d += c.recv(100)
check("websocket", d == b"\x81\x07echo:hi", d); c.close()
time.sleep(.5); p.terminate(); p.wait()

open(HOME + "/settings.properties", "w").write("rule.0.on=true\nrule.0.target=\\u8acb\\u6c42\\u6a19\\u982d\nrule.0.pattern=^User-Agent\\:.*$\nrule.0.replacement=X-Test\\: yes\n"
    "rule.1.on=true\nrule.1.target=Response body\nrule.1.pattern=secret\nrule.1.replacement=public!\n")
size = os.path.getsize(T + "/p.weir"); open(T + "/p.weir", "ab").write(b"\0\0\1\0junk")
p = start()
r = curl(S_ + "/a"); check("request rule", b"X-Test: yes" in r.stdout and b"User-Agent" not in r.stdout, r)
r = curl(S_ + "/gzip", "--compressed"); check("response rule on gzip body", r.stdout == b"public!-body", r)
time.sleep(.3); p.terminate(); p.wait()
log = open(T + "/log").read(); ids = [int(l.split()[0]) for l in log.splitlines() if l[:1].isdigit() and "  " in l and ":" not in l.split()[0]]
check("project reopened after torn write, ids continue", ids == list(range(1, len(ids) + 1)) and os.path.getsize(T + "/p.weir") > size, ids)
print("log tail:\n" + "\n".join(log.splitlines()[-6:])); print("project:", T + "/p.weir")
sys.exit(fails > 0)
