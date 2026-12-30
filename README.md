# Weir

A cross-platform intercepting HTTP/HTTPS proxy for security testing of websites and apps you are authorised to test. One `weir.jar` for Windows, Linux and macOS (macOS is not tested yet).

![Traffic page](docs/traffic.png)

Status: version 0.1.0. The interface is tested on Windows with Java 16 and 21, and the proxy engine on Linux with Java 21. It has not been tried on macOS yet. Clients can connect to Weir over HTTP/1.x only.

Only test systems you own or have written permission to test.

## Run

Needs Java 16 or newer. Download `weir.jar` from the [v0.1.0 release](https://github.com/nike515034/weir/releases/tag/v0.1.0), or build it yourself (see below).

    java -jar weir.jar
    java -jar weir.jar --port 9090 --project case.weir
    java -jar weir.jar --headless --bind 127.0.0.1 --project case.weir

The quickest start is **Open browser** at the top right (see below). To use another browser, a phone or an app instead:

1. Set its proxy to `127.0.0.1:8080`.
2. Open `http://weir.local` through the proxy, then download and trust the CA certificate. Firefox has its own certificate store.
3. If Chinese, Japanese or Korean content shows as boxes on Linux, install a font such as `fonts-noto-cjk`.

## Pages

| Page | Purpose |
|---|---|
| Traffic | Site tree, filters, body search, WebSocket messages, notes, copy as curl |
| Intercept | Hold and edit requests or responses, then forward or drop them |
| Replay | Edit and resend requests in tabs, with a history of every send |
| Fuzz | Mark positions with `«»`, four ways to combine lists, regex match and extract |
| Access | Repeat captured requests as another user and without a login, to find missing authorisation |
| Findings | Passive checks on captured traffic, TLS scan, HTML report |
| Codec | URL, Base64, hex, HTML, Unicode, JWT, hashes |
| Compare | Line-by-line comparison of two texts |
| Settings | Host overrides, client certificate, listener, CA, scope, passthrough hosts, upstream proxy, match and replace |

Right-click any request or response to send it, or just the selected text, to Replay, Fuzz, Codec or Compare, or to copy and export it.

Shortcuts (Cmd on macOS): Ctrl+1 to 9 switch pages, Ctrl+Enter forwards or sends, Ctrl+R in the Traffic table or a message sends to Replay.

## Open browser

**Open browser** (top right) starts the installed Chrome in its own profile, sent through Weir, localhost included. On Linux it also finds Chromium.

- You do not install the CA. Chrome is started with `--ignore-certificate-errors-spki-list` and the fingerprint of Weir's CA key, so only that key is accepted, and only in this window.
- The profile is deleted when Chrome closes, unless you tick "Keep logins after closing" in Settings.
- Chrome makes a few requests of its own to Google. Set a scope and tick "In scope only" to hide them.
- Closing Weir closes this Chrome.

## Testing helpers

- **Params view** on every request lists query, cookie, form and JSON values decoded. In an editor, double-click a value to change it; encoding and Content-Length follow.
- **Right-click in an editor** to convert the selection (URL, Base64, hex...) or switch between GET and POST. On any request you can copy a CSRF test page.
- **Replay**: import a curl command, follow redirects with updated cookies, rename or duplicate tabs, and race up to 50 copies. Tabs are saved in the project.
- **Intercept**: "Forward, hold response" stops only the answer to that request. Static files are skipped unless you tick them.
- **Findings** only reads captured traffic. "Scan TLS" is the exception: it connects to the server many times.

## Protocols

Set globally in Settings > Outgoing protocols, or per tab in Replay.

| Option | Values |
|---|---|
| HTTP | As written (follows the version in the request line), HTTP/1.0, HTTP/1.1, HTTP/2, Auto (ALPN) |
| TLS | 1.0, 1.1, 1.2, 1.3 |
| Ciphers | Every suite the Java runtime supports, including RC4, 3DES, DES, NULL and anonymous. The last two are off by default. |

The negotiated version and cipher suite appear below each Replay response and in the Traffic table's Protocol column.

## Good to know

- Server certificates are not verified and old TLS versions are allowed, so that legacy and self-signed targets work. Do not use it for everyday browsing.
- The CA private key is in `~/.weir/ca.p12`. Each computer generates its own. Keep it private.
- `.weir` project files hold complete traffic, which can include passwords and cookies, and are not encrypted.
- Browsers and apps reach Weir over HTTP/1.x; the protocol towards the target is your choice. Clients that only speak HTTP/2, such as most gRPC apps, cannot connect. HTTP/3 is not supported. Servers are asked for gzip instead of Brotli.
- HTTP/2 trailers are listed at the end of the recorded response header.
- Up to 20 MB of each response is stored. What the client receives is not affected.

## Build and test

    ./build.sh          # Linux, macOS; use build.bat on Windows
    python3 tests/e2e.py
    python3 tests/protocols.py    # also needs Node.js

## License

Weir is released under the [MIT License](LICENSE).

The look and feel is [FlatLaf](https://www.formdev.com/flatlaf/) (Apache License 2.0). Its license text is in `lib/flatlaf-LICENSE.txt` and inside `weir.jar`.

## Screenshots

![Access page](docs/access.png)
![Findings page](docs/findings.png)
![Editing parameters in Replay](docs/params.png)
