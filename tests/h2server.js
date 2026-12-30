// Test target: HTTP/2 over TLS (with HTTP/1.1 fallback) and cleartext HTTP/2. Usage: node h2server.js cert key
const h2 = require('http2'), fs = require('fs'), crypto = require('crypto');
function on(req, res) {
  const u = req.url;
  if (u === '/big') { res.end(Buffer.alloc(5000000, 'x')); return; }
  if (u === '/204') { res.statusCode = 204; res.end(); return; }
  if (u === '/len') { res.setHeader('content-length', '5'); res.end('fixed'); return; }
  if (u === '/trailers') { res.addTrailers({ 'grpc-status': '7' }); res.end('msg'); return; }
  if (u === '/reset') { res.stream.close(h2.constants.NGHTTP2_INTERNAL_ERROR); return; }
  if (req.method === 'POST') { const h = crypto.createHash('sha256'); req.on('data', d => h.update(d)); req.on('end', () => res.end(h.digest('hex'))); return; }
  res.setHeader('x-long', 'v'.repeat(300)); res.end(JSON.stringify({ v: req.httpVersion, h: req.headers }));
}
const a = h2.createSecureServer({ cert: fs.readFileSync(process.argv[2]), key: fs.readFileSync(process.argv[3]), allowHTTP1: true }, on);
const b = h2.createServer(on);
const host = process.argv[4] || '127.0.0.1';
const port = +(process.argv[5] || 0);
a.listen(port, host, () => b.listen(0, host, () => console.log(a.address().port + ' ' + b.address().port)));
