"""Proxy-level protocol checks: python3 tests/protocols.py  (needs java, node, curl, openssl)"""
import warnings; warnings.simplefilter("ignore")
import hashlib, http.server, json, os, socket, ssl, subprocess, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); T = tempfile.mkdtemp(); fails = 0
def check(n, ok, d=""):
    global fails; fails += not ok; print(("PASS " if ok else "FAIL ") + n, "" if ok else str(d)[:400])
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", T + "/k", "-out", T + "/c", "-subj", "/CN=x"], check=True, capture_output=True)
node = subprocess.Popen(["node", ROOT + "/tests/h2server.js", T + "/c", T + "/k"], stdout=subprocess.PIPE, text=True)
sec, clear = node.stdout.readline().split()
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        b = f"{self.request_version} {self.connection.version()}".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(T + "/c", T + "/k")
c.set_ciphers("ALL:@SECLEVEL=0"); c.minimum_version = ssl.TLSVersion.TLSv1; s.socket = c.wrap_socket(s.socket, server_side=True)
threading.Thread(target=s.serve_forever, daemon=True).start(); old = s.server_port
procs = []
def proxy(port, **kv):
    h = f"{T}/h{port}"; os.makedirs(h)
    open(h + "/settings.properties", "w").write("".join(f"net.{k}={v}\n" for k, v in kv.items()))
    p = subprocess.Popen(["java", "-Dweir.home=" + h, "-jar", ROOT + "/weir.jar", "--headless", "--port", str(port), "--project", h + "/p.weir"], stdout=open(h + "/log", "w"), stderr=subprocess.STDOUT); procs.append(p)
def curl(port, *a):
    return subprocess.run(["curl", "-sSk", "-m", "20", "--noproxy", "", "-x", f"http://127.0.0.1:{port}", *a], capture_output=True)
P2, PA, P10, P11, PT1, PT3 = range(18101, 18107)
proxy(P2, http="2"); proxy(PA, http="auto"); proxy(P10, http="1.0"); proxy(P11, http="1.1"); proxy(PT1, tls="TLSv1"); proxy(PT3, tls="TLSv1.3")
try:
    for p in range(P2, PT3 + 1):
        for _ in range(150):
            try: socket.create_connection(("127.0.0.1", p), 1).close(); break
            except OSError: time.sleep(.1)
    B, C, O = f"https://127.0.0.1:{sec}", f"http://127.0.0.1:{clear}", f"https://127.0.0.1:{old}"
    r = curl(P2, B + "/x", "-H", "X-Test: 1"); j = json.loads(r.stdout or b"{}"); check("h2 over TLS", j.get("v") == "2.0" and j["h"].get("x-test") == "1" and j["h"][":path"] == "/x", r)
    r = curl(P2, C + "/x"); check("h2 cleartext", b'"v":"2.0"' in r.stdout, r)
    r = curl(P2, B + "/big"); check("h2 5 MB flow control", r.stdout == b"x" * 5000000, len(r.stdout))
    blob = os.urandom(3000000); open(T + "/b", "wb").write(blob)
    r = curl(P2, B + "/p", "--data-binary", "@" + T + "/b"); check("h2 3 MB upload", r.stdout.decode() == hashlib.sha256(blob).hexdigest(), r)
    r = curl(P2, B + "/len", B + "/len", "-w", "%{num_connects}"); check("h2 stream reuse", r.stdout == b"fixed1fixed0", r)
    r = curl(P2, "-i", B + "/204"); check("h2 204", b"HTTP/1.1 204" in r.stdout and r.returncode == 0, r)
    r = curl(P2, "-I", B + "/len"); check("h2 HEAD", b"content-length: 5" in r.stdout and r.returncode == 0, r)
    r = curl(P2, B + "/trailers"); check("h2 trailers recorded", r.stdout == b"msg" and b"grpc-status: 7" in open(f"{T}/h{P2}/p.weir", "rb").read(), r)
    r = curl(P2, B + "/reset"); check("h2 reset reported", b"INTERNAL_ERROR" in r.stdout, r)
    r = curl(P2, "--http1.0", B + "/x"); check("h2 to HTTP/1.0 client", b'"v":"2.0"' in r.stdout and b"\r\n" not in r.stdout, r)
    r = curl(P2, O + "/"); check("h2 refused by old server", b"does not offer HTTP/2" in r.stdout, r)
    r = curl(PA, B + "/x"); check("auto picks h2", b'"v":"2.0"' in r.stdout, r)
    r = curl(PA, O + "/"); check("auto falls back to 1.1", b"HTTP/1.1 TLSv1.3" == r.stdout, r)
    r = curl(P10, O + "/"); check("forced HTTP/1.0", r.stdout.startswith(b"HTTP/1.0"), r)
    r = curl(P11, "--http1.0", O + "/"); check("forced HTTP/1.1", r.stdout.startswith(b"HTTP/1.1"), r)
    r = curl(PT1, O + "/"); check("TLS 1.0 downgrade", r.stdout.endswith(b"TLSv1"), r)
    r = curl(PT3, O + "/"); check("TLS 1.3 only", r.stdout.endswith(b"TLSv1.3"), r)
finally:
    for p in procs: p.terminate()
    node.terminate()
sys.exit(fails > 0)
