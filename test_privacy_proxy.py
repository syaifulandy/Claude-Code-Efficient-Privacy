"""Run: python3 test_privacy_proxy.py"""
import http.client
import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import privacy_proxy as P

TMP = Path(tempfile.mkdtemp())

# text -> parts that must not reach the LLM. Samples are Indonesian because the name, ID and address rules are
SECRETS = {
    "Halo, saya Budi satria, HP 0812-3456-7890, email budi.satria@abc.co.id": ["Budi", "satria", "3456", "abc.co.id"],
    "kirim ke pak budi, Bu Xaveria, dan BUDI SATRIA": ["budi", "Xaveria", "SATRIA"],
    '{"nama": "Xaverius Tukimin", "tgl_lahir": "1990-08-17", "nik": "3201011708900001"}': ["Xaverius", "Tukimin", "1990", "320101"],
    "nama,tgl_lahir\nSiti Aminah,17/08/1990\nAndi Wijaya,1 Mei 1988": ["Siti", "1990", "Wijaya", "1988"],
    "GET https://portal.abc.co.id:8443/api/users/123?token=abc123def456": ["abc.co.id", "abc123def456"],
    r'{"url":"https:\/\/api.abc.co.id\/v1","cb":"https%3A%2F%2Fsso.abc.co.id%2Fcb"}': ["abc.co.id"],
    "tolong scan example.id dan account.example.id, lalu http://intranet/login": ["example.id", "intranet"],
    "server 10.20.30.40:8443, 192.168.1.0/24, fe80::1a2b:3c4d, 00:1A:2B:3C:4D:5E": ["10.20", "192.168", "fe80", "1A:2B"],
    "Cookie: JSESSIONID=8F2A9C1D3E; theme=dark; role=admin": ["8F2A9C1D3E"],
    "Set-Cookie: sid=s%3Aabc123xyz; Path=/; HttpOnly": ["abc123xyz"],
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_123": ["eyJ", "abc-DEF_123"],
    "Authorization: Basic dXNlcjpwYXNz": ["dXNlcjpwYXNz"],
    "API_KEY=sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789": ["sk-ant"],
    "DB_PASSWORD=rahasia": ["rahasia"],
    "username=budi&password=qwertyui&submit=1": ["qwertyui"],
    "password: hunter2x lalu mysql -uroot -phunter2x": ["hunter2x"],         # second one has no label
    'const c = {"client_secret": "topsecret"}; <password>letmein9</password>': ["topsecret", "letmein9"],
    "postgres://admin:S3cret!@db.internal:5432/app": ["admin", "S3cret", "db.internal"],
    "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEA\n" * 8 + "-----END RSA PRIVATE KEY-----": ["MIIE"],
    "No. Rekening: 1234567890 a.n. Siti Aminah, Jl. Sudirman No. 12": ["1234567890", "Aminah", "Sudirman"],
    "PT Contoh Sejahtera Tbk, kartu 4111 1111 1111 1111": ["Contoh", "4111"],
    # value far from its label, or labelled only by a column title
    "NIK              : 3201011708900001\nNama             : XAVERIUS TUKIMIN": ["320101", "TUKIMIN"],
    "| id | nama | password |\n+----+------+---+\n| 1 | Xaverius Tukimin | mawar2024 |\n| 2 | Paijem | kucing |": ["Xaverius", "mawar2024", "Paijem", "kucing"],
    "INSERT INTO users (id,nama,no_rek) VALUES (1,'Xaverius Tukimin','1234567890'),(2,'Paijem','9876543210');": ["Tukimin", "1234567890", "Paijem", "9876"],
    "<tr><td>Password</td><td>Mawar2024!</td></tr>\n    'password'     => 'Melati2024!',": ["Mawar", "Melati"],
    '[{"name":"ci_session","value":"kq3v8n2m1l0p9o8i7u6y"},{"key":"password","value":"Mawar2024!"}]': ["kq3v8n", "Mawar"],
    'cookies = {"auth": "5f4dcc3b5aa765d61d8327deb882cf99"}; curl -b "remember=kq3v8n2m1l0p9o" -u admin:Rahasia123 x': ["5f4dcc", "kq3v8n", "Rahasia"],
    'Content-Disposition: form-data; name="password"\r\n\r\nRahasia123!\r\n--x': ["Rahasia123"],
    "budi.satria@abc.co.id / P@ssw0rd123\nadmin:Mawar2024!\nOTP: 482913\nDB_PASS=Xy7;Kp2(mQ9": ["P@ss", "Mawar", "482913", "Kp2"],
    "page.fill('#password', 'Mawar2024!'); root@srv-db01:~# ping 10.10.1.{1..20}": ["Mawar", "srv-db01", "10.10.1"],
    # inside escapes
    json.dumps({"r": "GET / HTTP/1.1\r\nCookie: auth=5f4dcc3b5aa765d6; uid=1\r\n\r\nBudi Satria\n081234567890"}): ["5f4dcc", "Budi", "0812"],
    "q=%7B%22nik%22%3A%223201011708900001%22%2C%22token%22%3A%22a1b2c3d4e5f6a7b8%22%7D": ["320101", "a1b2c3"],
    r"ABC\nurul.hidayah dan C:\Users\rina.sari\x": ["nurul", "rina"],
    "Arif Tukimin, transfer BCA 1234567890, lahir 17 Agt 1990, telp (021) 555-1234, jl melati no 12": ["Arif", "1234567890", "1990", "555", "melati"],
}
# code and ordinary text that must pass unchanged
HARMLESS = """\
if user.id == self.item.id: password = get_password(); token = self.token
import os.path; x = a[1::2]; std::string s; version 1.2.3; at 12:34:56; Chrome/120.0.0.0
password: string; const { token, password } = req.body; max_tokens: 4096
https://github.com/a/b http://localhost:3000 http://127.0.0.1:8080 https://example.com/x
main.py index.html settings.local.json .env.local d41d8cd98f00b204e9800998ecf8427e
Server: Microsoft-IIS/10.0; fopen('php://input'); Cookie: role=administrator; $password = $_POST['x'];
Role: admin, status 200, id=12345, 2026-12-25, theme=dark, ZIP-1 SKIP-2, budi pekerti"""


def masked(text, vault, terms=()):
    body, real = P.mask({"x": text}, vault, terms)
    return body["x"], real


def test_mask():
    vault = P.Vault(TMP / "a.jsonl")
    for text, leaks in SECRETS.items():
        out, real = masked(text, vault)
        assert not [x for x in leaks if x in out], out
        assert P.restore(out, real) == text, out
    assert masked(HARMLESS, vault)[0] == HARMLESS, masked(HARMLESS, vault)[0]

    # same value = same placeholder, also after a restart
    out, _ = masked("Budi Satria", vault)
    assert out == masked("Budi Satria", P.Vault(TMP / "a.jsonl"))[0] and out.startswith("PERSON-")
    assert (TMP / "a.jsonl").stat().st_mode & 0o077 == 0

    # original text that looks like a placeholder is not swapped with someone else's data
    out, real = masked("PERSON-1 dan IP-2", vault)
    assert "PERSON-1" not in out and P.restore(out, real) == "PERSON-1 dan IP-2"
    assert P.restore("PERSON-1", real) == "PERSON-1"

    # terms.txt: other capitals and separators still match, and a term glued to digits or letters can still be restored
    text = "PROYEK GARUDA, proyek_garuda2024, MYPROYEK GARUDA"
    out, real = masked(text, vault, (("CONFIDENTIAL", "Proyek Garuda"),))
    assert "garuda" not in out.lower() and P.restore(out, real) == text


def test_memory():
    """A value that once had a label stays hidden in another conversation without it, also after a restart and a truncated vault line."""
    path = TMP / "m.jsonl"
    masked('{"nama": "Xaverius Tukimin", "password": "hunter2x"}', P.Vault(path))
    path.write_text(path.read_text() + '\n["PERSON-9", "terpo')
    out, real = masked("akun Xaverius Tukimin (xaverius.tukimin) pakai hunter2x", P.Vault(path))
    assert out == "akun PERSON-1 (PERSON-2) pakai PASSWORD-1", out
    assert P.restore(out, real) == "akun Xaverius Tukimin (xaverius.tukimin) pakai hunter2x"

    # a host after an escape gets the same placeholder as the plain host, and is restorable even after a capital letter
    out, real = masked(r"https://api.abc.co.id https:\u002F\u002Fapi.abc.co.id", P.Vault(path))
    assert out == r"https://DOMAIN-1 https:\u002F\u002FDOMAIN-1", out
    assert P.restore(out, real) == r"https://api.abc.co.id https:\u002F\u002Fapi.abc.co.id"


def test_structure():
    vault = P.Vault(TMP / "b.jsonl")
    thinking = {"type": "thinking", "thinking": "tentang 10.9.8.7", "signature": "abc"}
    image = {"type": "image", "source": {"type": "base64", "data": "AAAA"}, "cache_control": {"type": "ephemeral"}}
    body = {"model": "m", "system": "kontak budi@abc.co.id", "tools": [{"name": "t", "description": "host 10.9.8.7"}], "messages": [
        {"role": "assistant", "content": [thinking, {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {
            "command": "ping 10.9.8.7", "password": "rahasia", "name": "Budi Satria"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": [{"type": "text", "text": "10.9.8.7 ok"}, image]}]}]}
    before = json.dumps(body)
    out, _ = P.mask(body, vault)
    assert json.dumps(body) == before
    assert out["messages"][0]["content"][0] == thinking                       # signed: must stay intact
    call, result = out["messages"][0]["content"][1], out["messages"][1]["content"][0]
    assert (call["id"], call["name"], result["tool_use_id"]) == ("toolu_1", "Bash", "toolu_1")
    out["messages"][0]["content"].pop(0)
    assert not [x for x in ("10.9.8.7", "rahasia", "Budi", "budi@", "AAAA") if x in json.dumps(out)], out
    assert result["content"][1] == {"type": "text", "text": P.DROPPED, "cache_control": {"type": "ephemeral"}}
    assert out["system"][-1]["text"] == P.NOTE


def sse(*events):
    return b"".join(b"event: %s\ndata: %s\n\n" % (e["type"].encode(), json.dumps(e).encode()) for e in events)


def blocks(raw):
    """Reassemble each block from the stream, the way the client does."""
    out = {}
    for e in (json.loads(x[5:]) for x in raw.splitlines() if x.startswith(b"data:")):
        if e["type"] == "content_block_delta":
            out[e["index"]] = out.get(e["index"], "") + "".join(v for k, v in e["delta"].items() if k != "type")
    return out


def stream(parts):
    events = []
    for i, (kind, delta, field, text, cut) in enumerate(parts):
        events += [{"type": "content_block_start", "index": i, "content_block": {"type": kind}}]
        events += [{"type": "content_block_delta", "index": i, "delta": {"type": delta, field: x}} for x in (text[:cut], text[cut:])]
        events += [{"type": "content_block_stop", "index": i}]
    return sse(*events, {"type": "message_stop"})


def test_stream():
    real = {"PERSON-1": 'Budi "B" Satria', "PERSON-12": "Siti", "BIRTHDATE-3": "17-08-1990"}
    text, args = "Halo PERSON-12 dan PERSON-1, BIRTHDATE-3", json.dumps({"a": "x\nPERSON-1", "b": "PERSON-12"})
    for cut in range(len(args) + 1):                                          # placeholder cut at every possible position
        raw = stream([("text", "text_delta", "text", text, cut), ("tool_use", "input_json_delta", "partial_json", args, cut),
                      ("thinking", "thinking_delta", "thinking", "PERSON-1", 3)])
        got = blocks(b"".join(P.restore_stream(raw.splitlines(True), real)))
        assert got[0] == 'Halo Siti dan Budi "B" Satria, 17-08-1990', got
        assert json.loads(got[1]) == {"a": 'x\nBudi "B" Satria', "b": "Siti"}, got
        assert got[2] == "PERSON-1"


class FakeLLM(BaseHTTPRequestHandler):
    """Records what it receives, then echoes it."""
    protocol_version = "HTTP/1.1"
    seen = []

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        self.seen.append(raw.decode())
        said = json.loads(raw)["messages"][0]["content"]
        if json.loads(raw).get("stream"):
            kind, data = "text/event-stream", stream([("text", "text_delta", "text", said, 9)])
        else:
            kind, data = "application/json", json.dumps({"role": "assistant", "content": [{"type": "text", "text": said}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data) + 5 * said.startswith("cut off")))        # promises more than it sends
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def log_message(self, *args):
        pass


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_port


def test_http():
    P.Proxy.upstream = urlsplit(f"http://127.0.0.1:{serve(FakeLLM)}")
    P.Proxy.vault, P.Proxy.terms_file = P.Vault(TMP / "c.jsonl"), TMP / "terms.txt"
    P.Proxy.terms_file.write_text("# comment\nCOMPANY=Bank Contoh\n")
    port = serve(P.Proxy)

    def post(body, headers={}, path="/v1/messages"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("POST", path, body, headers)
        reply = conn.getresponse()
        return reply.status, reply.read()

    said = "Budi Satria di bank contoh, 10.20.30.40"
    ask = {"messages": [{"role": "user", "content": said}]}
    status, data = post(json.dumps(ask))
    assert status == 200 and json.loads(data)["content"][0]["text"] == said
    status, data = post(json.dumps(ask | {"stream": True}))
    assert status == 200 and blocks(data)[0] == said
    assert len(FakeLLM.seen) == 2 and not [x for x in ("Budi", "contoh", "10.20") if x in "".join(FakeLLM.seen)], FakeLLM.seen

    post(json.dumps(ask | {"tools": [{"name": "t"}]}))
    assert (TMP / "last_request.json").read_text() == FakeLLM.seen.pop()

    # what cannot be checked never reaches the upstream
    assert post(b"\x89PNG Budi Satria")[0] == 415
    assert post(json.dumps(ask), path="/api/domain_info?domain=portal.abc.co.id")[0] == 403
    assert post(json.dumps(ask), {"Host": "jahat.example:8081"})[0] == 403
    assert post(json.dumps(ask), {"Origin": "https://jahat.example"})[0] == 403
    assert post(iter([b"{}"]), {"Transfer-Encoding": "chunked"})[0] == 411
    assert len(FakeLLM.seen) == 2
    P.Proxy.upstream = urlsplit("http://127.0.0.1:1")
    assert post(json.dumps(ask))[0] == 502


def test_cut_off():
    """A reply cut off upstream must look cut off to the client too."""
    P.Proxy.upstream = urlsplit(f"http://127.0.0.1:{serve(FakeLLM)}")
    P.Proxy.vault, P.Proxy.terms_file = P.Vault(TMP / "d.jsonl"), TMP / "missing.txt"
    port = serve(P.Proxy)
    for streaming in (True, False):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("POST", "/v1/messages", json.dumps({"stream": streaming, "messages": [{"role": "user", "content": "cut off"}]}))
        try:
            data = conn.getresponse().read()
        except (http.client.HTTPException, ConnectionError):
            continue
        raise AssertionError(f"looks complete: {data}")


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
            print("ok", name)
