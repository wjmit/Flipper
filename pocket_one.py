#!/usr/bin/env python3
"""Pocket One: an unofficial phone app inspired by the Flipper Zero and Flipper One.

Run it on your Android phone in Termux:
    pkg install python
    python pocket_one.py
then open the printed address in Chrome on the same phone.

The three Wi-Fi tools also need the Termux:API app, the command
"pkg install termux-api", its location permission, and Location turned on.
They read what Android reports. They do not capture anyone's traffic.

Standard library only. The server listens on 127.0.0.1, so other devices
cannot reach it. Scans are limited to private addresses. Use them only on
networks you own or manage.
"""
import argparse
import datetime
import ipaddress
import json
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
         139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB file share", 515: "Printer",
         548: "AFP file share", 554: "RTSP camera", 631: "IPP printer", 1883: "MQTT",
         3000: "Web app", 3306: "MySQL", 3389: "Remote Desktop", 5000: "Web app",
         5432: "PostgreSQL", 5900: "VNC", 7497: "IBKR TWS paper", 7496: "IBKR TWS live",
         8000: "Web app", 8080: "HTTP alternate", 8443: "HTTPS alternate", 8888: "Jupyter",
         9100: "Raw printer", 32400: "Plex"}
FIND_PORTS = (80, 443, 22, 445, 53, 8080, 62078)


class ToolError(Exception):
    """A problem worth showing to the person in plain words."""


def split_host(text, default_port=443):
    text = re.sub(r"^\w+://", "", str(text).strip()).split("/")[0]
    port = default_port
    if text.count(":") == 1:
        text, port_text = text.split(":")
        if not port_text.isdigit() or not 0 < int(port_text) < 65536:
            raise ToolError("The port must be a number from 1 to 65535.")
        port = int(port_text)
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,253}", text):
        raise ToolError("Enter a site such as example.com, or an address.")
    return text, port


def resolve(host):
    try:
        return socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
    except OSError:
        raise ToolError(f"Could not find {host}. Check the name and your connection.")


def local_ip():
    """The address the phone would send from. Connecting UDP sends no data."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
        except OSError:
            return None


def probe(ip, port, timeout):
    """'open', 'closed' (something answered with a refusal) or None."""
    try:
        with socket.create_connection((ip, port), timeout):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return None


def lan_network():
    ip = local_ip()
    if not ip or not ipaddress.ip_address(ip).is_private:
        raise ToolError("This phone is not on a private network. Join your Wi-Fi first.")
    # Android hides the real mask, so this assumes the usual 256-address range.
    return ip, ipaddress.ip_network(f"{ip}/24", strict=False)


def info(_args):
    ip = local_ip()
    try:
        socket.getaddrinfo("example.com", 443)
        dns_ok = True
    except OSError:
        dns_ok = False
    rng = None
    if ip and ipaddress.ip_address(ip).is_private:
        rng = str(ipaddress.ip_network(f"{ip}/24", strict=False))
    return {"ip": ip, "range": rng, "dns": dns_ok,
            "online": probe("1.1.1.1", 443, 2) == "open", "python": platform.python_version()}


def scan(_args, network=None):
    me, net = network or lan_network()

    def look(ip):
        ip = str(ip)
        if ip != me and not any(probe(ip, p, 0.5) for p in FIND_PORTS):
            return None
        try:
            name = socket.gethostbyaddr(ip)[0]
        except OSError:
            name = ""
        return {"ip": ip, "name": name, "me": ip == me}

    with ThreadPoolExecutor(64) as pool:
        found = [d for d in pool.map(look, net.hosts()) if d]
    return {"range": str(net), "found": found}


def ports(args):
    host, _ = split_host(args.get("host", ""))
    ip = resolve(host)
    if not ipaddress.ip_address(ip.split("%")[0]).is_private:
        raise ToolError("Port check only works on private addresses, such as 192.168.1.1.")
    with ThreadPoolExecutor(32) as pool:
        states = list(pool.map(lambda p: probe(ip, p, 1.0), PORTS))
    opened = [{"port": p, "name": PORTS[p]} for p, st in zip(PORTS, states) if st == "open"]
    return {"checked": len(PORTS), "open": sorted(opened, key=lambda x: x["port"])}


def ping(args):
    """Time to open a TCP connection. Works without root, unlike raw ICMP."""
    host, port = split_host(args.get("host", ""))
    ip = resolve(host)
    start = time.perf_counter()
    state = probe(ip, port, 2)
    return {"ms": (time.perf_counter() - start) * 1000 if state else None}


def dns(args):
    host, _ = split_host(args.get("host", ""))
    start = time.perf_counter()
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        raise ToolError(f"Could not find {host}. Check the name and your connection.")
    ms = (time.perf_counter() - start) * 1000
    addresses = list(dict.fromkeys(f[4][0] for f in found))
    try:
        name = socket.gethostbyaddr(addresses[0])[0]
    except OSError:
        name = ""
    return {"ms": ms, "addresses": addresses, "name": "" if name == host else name}


def cert(args):
    host, port = split_host(args.get("host", ""))
    try:
        with socket.create_connection((host, port), 6) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as s:
                c, version = s.getpeercert(), s.version()
    except ssl.SSLCertVerificationError as e:
        raise ToolError(f"Not trusted: {e.verify_message}.")
    except OSError:
        raise ToolError(f"No secure connection to {host} on port {port}.")
    ends = ssl.cert_time_to_seconds(c["notAfter"])
    issuer = {k: v for part in c["issuer"] for k, v in part}
    names = dict.fromkeys(issuer[k] for k in ("organizationName", "commonName") if k in issuer)
    return {"expires": datetime.date.fromtimestamp(ends).isoformat(),
            "days": int((ends - time.time()) // 86400), "issuer": ", ".join(names), "version": version}


def wake(args):
    digits = re.sub(r"[^0-9A-Fa-f]", "", str(args.get("mac", "")))
    if len(digits) != 12:
        raise ToolError("A MAC address has 12 digits, such as A1:B2:C3:D4:E5:F6.")
    packet = b"\xff" * 6 + bytes.fromhex(digits) * 16
    _, net = lan_network()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            s.sendto(packet, (str(net.broadcast_address), 9))
        except OSError:
            raise ToolError("The phone could not send on this network. Check Wi-Fi is on.")
    return {"sent": len(packet)}


def termux(command):
    """Run a Termux:API command and return its JSON."""
    if not shutil.which(command):
        raise ToolError("Wi-Fi tools need Termux:API. Install that app from F-Droid, then run: pkg install termux-api")
    try:
        out = subprocess.run([command], capture_output=True, text=True, timeout=10).stdout
        data = json.loads(out)
    except subprocess.TimeoutExpired:
        raise ToolError("Termux:API did not answer. Install the Termux:API app from F-Droid and open it once.")
    except ValueError:
        raise ToolError("Termux:API gave no result. Allow it the Location permission in Android settings.")
    problem = isinstance(data, dict) and (data.get("API_ERROR") or data.get("error"))
    if problem:
        raise ToolError(f"{problem}. Turn on Location and allow it for Termux:API.")
    return data


def channel(mhz):
    if mhz == 2484:
        return "2.4", 14
    if mhz < 2500:
        return "2.4", (mhz - 2407) // 5
    if mhz >= 5945:
        return "6", (mhz - 5950) // 5
    return "5", (mhz - 5000) // 5


def security(caps):
    if "EAP" in caps:
        return "Enterprise"
    if "SAE" in caps:
        return "WPA2/WPA3" if "PSK" in caps else "WPA3"
    if "WPA2" in caps or "RSN" in caps:
        return "WPA2"
    if "WPA" in caps:
        return "WPA (old)"
    if "WEP" in caps:
        return "WEP (broken)"
    return "Encrypted open" if "OWE" in caps else "Open"


def best_channel(nets):
    """The 2.4 GHz channel of 1, 6 and 11 with the least overlapping signal power."""
    seen = [n for n in nets if n["band"] == "2.4"]
    if not seen:
        return None
    load = {c: sum(10 ** (n["rssi"] / 10) for n in seen if abs(n["channel"] - c) < 5) for c in (1, 6, 11)}
    return min(load, key=load.get)


def wifi(_args):
    nets, now = [], time.clock_gettime(time.CLOCK_BOOTTIME)
    for s in termux("termux-wifi-scaninfo"):
        band, ch = channel(s["frequency_mhz"])
        caps = s.get("capabilities", "")
        nets.append({"ssid": s.get("ssid") or "", "bssid": s.get("bssid") or "", "rssi": s["rssi"], "band": band,
                     "channel": ch, "width": s.get("channel_bandwidth_mhz", "?"), "security": security(caps),
                     "wps": "WPS" in caps, "age": max(0, round(now - s.get("timestamp", 0) / 1e6))})
    nets.sort(key=lambda n: -n["rssi"])
    return {"networks": nets, "best": best_channel(nets), "age": min((n["age"] for n in nets), default=None)}


def signal(_args):
    c = termux("termux-wifi-connectioninfo")
    rssi = c.get("rssi", -127)
    if rssi <= -127:
        raise ToolError("This phone is not connected to Wi-Fi.")
    band, ch = channel(c["frequency_mhz"])
    name = c.get("ssid") or ""
    return {"rssi": rssi, "ssid": "" if "unknown" in name else name, "speed": c.get("link_speed_mbps"),
            "band": band, "channel": ch}


TOOLS = {"wifi": wifi, "signal": signal, "info": info, "scan": scan, "ports": ports, "ping": ping, "dns": dns, "cert": cert, "wake": wake}
TOKEN = secrets.token_hex(16)
ICON = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><path fill="#f26a1b" d="M0 0h64v64H0z"/>'
        '<rect x="12" y="13" width="40" height="22" rx="3" fill="#22120a"/><path fill="#fff1e4" d="M17 19h22v3H17zm0 6h14v3H17z"/>'
        '<circle cx="32" cy="46" r="7" fill="#22120a"/></svg>')
MANIFEST = json.dumps({"name": "Pocket One", "short_name": "Pocket One", "start_url": "/", "display": "standalone",
                       "background_color": "#f26a1b", "theme_color": "#f26a1b",
                       "icons": [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml"}]})
HEAD = '<link rel="manifest" href="/manifest.json"><link rel="icon" href="/icon.svg">'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body, kind):
        body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def host_ok(self):
        """Refuse other host names, so a web page cannot reach this by DNS tricks."""
        port = self.server.server_port
        if self.headers.get("Host") in (f"localhost:{port}", f"127.0.0.1:{port}"):
            return True
        self.reply(403, "Forbidden", "text/plain")
        return False

    def do_GET(self):
        if not self.host_ok():
            return
        if self.path == "/":
            page = PAGE.replace('const TOKEN = "";', f'const TOKEN = "{TOKEN}";').replace("<!--HEAD-->", HEAD)
            self.reply(200, page, "text/html; charset=utf-8")
        elif self.path == "/manifest.json":
            self.reply(200, MANIFEST, "application/manifest+json")
        elif self.path == "/icon.svg":
            self.reply(200, ICON, "image/svg+xml")
        else:
            self.reply(404, "Not found", "text/plain")

    def do_POST(self):
        if not self.host_ok():
            return
        if not secrets.compare_digest(self.headers.get("X-Token", ""), TOKEN):
            return self.reply(403, "{}", "application/json")
        tool = TOOLS.get(self.path.removeprefix("/api/"))
        if not tool:
            return self.reply(404, '{"error":"Unknown tool."}', "application/json")
        try:
            size = min(int(self.headers.get("Content-Length", 0)), 4096)
            result = tool(json.loads(self.rfile.read(size) or b"{}"))
        except ToolError as e:
            result = {"error": str(e)}
        except Exception as e:  # keep the server alive and show what broke
            result = {"error": f"Unexpected problem: {type(e).__name__}: {e}"}
        self.reply(200, json.dumps(result), "application/json")


def main():
    ap = argparse.ArgumentParser(description="Pocket One phone app")
    ap.add_argument("--port", type=int, default=8765)
    port = ap.parse_args().port
    try:
        server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError:
        raise SystemExit(f"Port {port} is in use. Try: python pocket_one.py --port {port + 1}")
    print(f"Open http://localhost:{port} in Chrome on this phone. Press Ctrl+C here to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Pocket One</title>
<meta name="claude:search" content="Pocket One is an unofficial phone app inspired by the Flipper Zero and Flipper One handhelds. An orange device face holds a small pixel screen, a direction pad and app keys. It reads, saves, copies and writes NFC tags, explores Bluetooth devices, and opens Wi-Fi and network tools, a USB serial terminal and phone details. The network tools need its companion Python file.">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#f26a1b">
<!--HEAD-->
<style>
/* Screen font: Spleen 6x12, Copyright (c) 2018-2026 Frederic Cambus, BSD 2-Clause.
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

  * Redistributions of source code must retain the above copyright
    notice, this list of conditions and the following disclaimer.

  * Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS
BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
*/
*{box-sizing:border-box;min-width:0}
:root{color-scheme:light}
body{margin:0;min-height:100dvh;background:#f26a1b;color:#2a1206;font:500 15px/1.4 system-ui,sans-serif;display:grid;place-items:center;-webkit-tap-highlight-color:transparent;overscroll-behavior:none}
main{width:100%;max-width:560px;min-height:min(100dvh,860px);padding:14px 12px 20px;display:flex;flex-direction:column;gap:18px;user-select:none;-webkit-user-select:none}
.glass{background:#22120a;border-radius:14px;padding:12px 0;display:grid;place-items:center;margin:0 -10px}
canvas{display:block;image-rendering:pixelated;touch-action:none;cursor:pointer}
button{font:inherit;color:inherit;border:0;cursor:pointer;touch-action:manipulation}
button:focus-visible,canvas:focus-visible,input:focus-visible{outline:3px solid #fff;outline-offset:3px}
.keys{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px}
.keys button{height:52px;border-radius:10px;background:#fff1e4;font-weight:600;box-shadow:0 4px 0 #a83f05}
.keys .run{background:#22120a;color:#fff}
.keys button:active,.back:active{transform:translateY(3px);box-shadow:0 1px 0 #a83f05}
.lower{flex:1;display:grid;place-items:center;position:relative;padding:4px 0 54px}
.pad{width:min(270px,74vw);aspect-ratio:1;border-radius:50%;background:#22120a;display:grid;grid-template:1fr 1.15fr 1fr/1fr 1.15fr 1fr;box-shadow:0 6px 0 #a83f05;overflow:hidden}
.pad button{background:none;color:#fff1e4;display:grid;place-items:center}
.pad button:active{background:#54301c}
.pad svg{width:26px;fill:currentColor}
.pad [data-k=up]{grid-area:1/2}.pad [data-k=left]{grid-area:2/1}.pad [data-k=ok]{grid-area:2/2;background:#f26a1b;color:#22120a;border-radius:50%;font-weight:700;font-size:18px}.pad [data-k=ok]:active{background:#ff8a45}.pad [data-k=right]{grid-area:2/3}.pad [data-k=down]{grid-area:3/2}
.back{position:absolute;right:0;bottom:0;height:52px;padding:0 24px;border-radius:26px;background:#fff1e4;font-weight:600;box-shadow:0 4px 0 #a83f05}
.name{position:absolute;left:2px;bottom:4px;margin:0;line-height:1.25;font-size:14px}
.name b{display:block;font-size:20px;font-weight:700}
dialog{border:0;border-radius:16px;padding:20px;width:min(420px,calc(100vw - 32px));background:#fff1e4;color:#2a1206;margin:12vh auto auto}
dialog::backdrop{background:#22120ab3}
label{display:block;font-weight:600;font-size:17px;margin-bottom:10px}
input{width:100%;height:50px;font:inherit;font-size:17px;padding:0 12px;border:2px solid #22120a;border-radius:10px;background:#fff;color:#2a1206}
.act{display:flex;gap:10px;justify-content:flex-end;margin-top:16px}
.act button{height:48px;padding:0 20px;border-radius:10px;background:none;font-weight:600}
.act [value=ok]{background:#22120a;color:#fff}
dialog button:focus-visible,input:focus-visible{outline-color:#f26a1b}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:pre}
@media(max-height:640px) and (orientation:portrait){.pad{width:min(210px,58vw)}main{gap:12px}}
@media(orientation:landscape) and (max-height:560px){main{max-width:none;min-height:100dvh;display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);grid-template-rows:auto 1fr;gap:12px 20px;align-items:center}.lower{grid-area:1/2/3/3;padding-bottom:0}.pad{width:min(230px,62vh)}.name{display:none}.pad{justify-self:start}.glass{margin:0}}
@media(min-width:600px) and (min-height:561px){main{max-width:1000px;min-height:100dvh;padding:20px;display:grid;grid-template:auto minmax(0,1fr)/repeat(2,minmax(0,1fr));gap:20px 28px;align-items:center}.glass{grid-column:1/3;margin:0;padding:18px 0}.keys{grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.keys button{height:68px;font-size:18px}.keys .run{grid-column:1/3}.lower{padding:0 0 40px}.pad{width:min(290px,32vh)}.name{display:none}.back{height:60px;border-radius:30px;font-size:18px}}
</style>
</head>
<body>
<main>
<div class="glass"><canvas id="lcd" width="256" height="144" tabindex="0" role="img" aria-label="Device screen. Its text is read out as it changes."></canvas></div>
<div class="keys">
<button data-k="esc">Esc</button><button data-k="view">View</button><button data-k="power">Power</button><button data-k="edit">Edit</button><button data-k="run" class="run">Run</button>
</div>
<div class="lower">
<div class="pad">
<button data-k="up" aria-label="Up"><svg viewBox="0 0 10 10"><path d="M5 2 9 8H1z"/></svg></button>
<button data-k="left" aria-label="Page up"><svg viewBox="0 0 10 10"><path d="M2 5 8 1v8z"/></svg></button>
<button data-k="ok">OK</button>
<button data-k="right" aria-label="Page down"><svg viewBox="0 0 10 10"><path d="M8 5 2 1v8z"/></svg></button>
<button data-k="down" aria-label="Down"><svg viewBox="0 0 10 10"><path d="M5 8 1 2h8z"/></svg></button>
</div>
<p class="name"><b>Pocket One</b>Unofficial</p>
<button data-k="back" class="back">Back</button>
</div>
<div id="say" class="sr" aria-live="polite"></div>
</main>
<dialog id="ask"><form method="dialog"><label id="askl" for="askv"></label><input id="askv" autocomplete="off" autocapitalize="off" spellcheck="false"><div class="act"><button type="button" id="askx">Cancel</button><button value="ok">Save</button></div></form></dialog>
<script>
{
const TOKEN = "";
const FONT = Uint8Array.from(atob("AAAAAAAAAAAAAAAAACAgICAgIAAgAAAAAFBQUAAAAAAAAAAAAABQ+FBQUPhQAAAAIHigoHAoKCjwIAAAAAhIUBAgKEhAAAAAADBISDBglIh0AAAAACAgIAAAAAAAAAAAGCBAQEBAQEAgGAAAYBAICAgICAgQYAAAAAAASDD8MEgAAAAAAAAAICD4ICAAAAAAAAAAAAAAACAgQAAAAAAAAAD4AAAAAAAAAAAAAAAAAAAgAAAACAgQECAgQECAgAAAAHCImKjIiIhwAAAAACBgICAgICBwAAAAAHCICAhwgID4AAAAAHCICDAICIhwAAAAAICAkJCQ+BAQAAAAAPiAgPAICAjwAAAAAHCAgPCIiIhwAAAAAPiICBAgICAgAAAAAHCIiHCIiIhwAAAAAHCIiIh4CAhwAAAAAAAAACAAAAAgAAAAAAAAACAAACAgQAAAAAgQIEBAIBAIAAAAAAAAAPgA+AAAAAAAAEAgEAgIECBAAAAAAHCICBAgIAAgAAAAAHCIiLi4uIB4AAAAAHCIiIj4iIiIAAAAAPCIiPCIiIjwAAAAAHiAgICAgIB4AAAAAPCIiIiIiIjwAAAAAHiAgPCAgIB4AAAAAHiAgPCAgICAAAAAAHiAgLiIiIh4AAAAAIiIiPiIiIiIAAAAAHAgICAgICBwAAAAAHAgICAgICDAAAAAAIiIkOCQiIiIAAAAAICAgICAgIB4AAAAAIjY+KiIiIiIAAAAAIjIyKiomJiIAAAAAHCIiIiIiIhwAAAAAPCIiIjwgICAAAAAAHCIiIiIiIhwGAAAAPCIiIjwiIiIAAAAAHiAgHAICAjwAAAAAPggICAgICAgAAAAAIiIiIiIiIh4AAAAAIiIiIiIiHBwAAAAAIiIiIio+NiIAAAAAIiIUCBQiIiIAAAAAIiIiIh4CAjwAAAAAPgIECBAgID4AAAAeEBAQEBAQEBAeAAAgIBAQCAgEBAICAAAeAgICAgICAgIeAAAACBQiAAAAAAAAAAAAAAAAAAAAAAA+AAAAEAgEAAAAAAAAAAAAAAAcAh4iIh4AAAAAICA8IiIiIjwAAAAAAAAeICAgIB4AAAAAAgIeIiIiIh4AAAAAAAAeIiI+IB4AAAAADhAQPBAQEBAAAAAAAAAeIiIiIhwCPAAAICA8IiIiIiIAAAAACAAYCAgICAwAAAAABAAEBAQEBAQYAAAAICAkKDAoJCIAAAAAEBAQEBAQEAwAAAAAAAA8KioqIiIAAAAAAAA8IiIiIiIAAAAAAAAcIiIiIhwAAAAAAAA8IiIiIjwgICAAAAAeIiIiIh4CAgIAAAAeIiAgICAAAAAAAAAeIBwCAjwAAAAAEBA4EBAQEAwAAAAAAAAiIiIiIh4AAAAAAAAiIiIiFAgAAAAAAAAiIio+NiIAAAAAAAAiIhwcIiIAAAAAAAAiIiIiIh4CAjwAAAA+AgQIED4AAAAGCAgIMDAICAgGAAAICAgICAgICAgIAAAYBAQEAwMEBAQYAAAAAAAAABIsAAAAAAA"), c => c.charCodeAt(0));
const $ = id => document.getElementById(id), cv = $("lcd"), g = cv.getContext("2d");
const COLS = 40, ROWS = 8, RH = 14;
const wait = ms => new Promise(r => setTimeout(r, ms));

/* ---------- saved settings ---------- */
const cfg = { host: "example.com", lan: "", mac: "", tag: "https://", baud: "115200", look: "orange", tags: [], uuid: "" };
try { Object.assign(cfg, JSON.parse(localStorage.getItem("pocket-one") || "{}")); } catch {}
if (!Array.isArray(cfg.tags)) cfg.tags = [];
const save = () => { try { localStorage.setItem("pocket-one", JSON.stringify(cfg)); return true; } catch { return false; } };

/* ---------- screen ---------- */
const LOOKS = { orange: [[28, 12, 2], [255, 150, 52]], light: [[0, 0, 0], [255, 255, 255]], dark: [[255, 255, 255], [0, 0, 0]] };
const gray = v => { const [a, b] = LOOKS[cfg.look] || LOOKS.orange; return `rgb(${a.map((c, i) => Math.round(c + (b[i] - c) * v / 63))})`; };
const clean = s => String(s).replace(/[\u2018\u2019]/g, "'").replace(/[\u201c\u201d]/g, '"').replace(/[^\x20-\x7e]/g, "?");
function text(s, x, y, v) {
  g.fillStyle = gray(v);
  s = clean(s);
  for (let i = 0; i < s.length; i++) {
    const o = (s.charCodeAt(i) - 32) * 12;
    for (let r = 0; r < 12; r++) for (let c = 0; c < 6; c++) if (FONT[o + r] & (128 >> c)) g.fillRect(x + i * 6 + c, y + r, 1, 1);
  }
}
const box = (x, y, w, h, v) => { g.fillStyle = gray(v); g.fillRect(x, y, w, h); };
function wrap(s) {
  const out = []; let line = "";
  for (let w of clean(s).split(" ")) {
    while (w.length > COLS) { if (line) { out.push(line); line = ""; } out.push(w.slice(0, COLS)); w = w.slice(COLS); }
    if ((line + " " + w).trim().length > COLS) { out.push(line); line = w; } else line = line ? line + " " + w : w;
  }
  out.push(line); return out;
}
let on = true, spoken = "";
function draw() {
  if (!on) { g.fillStyle = "#1b1b1b"; g.fillRect(0, 0, 256, 144); $("say").textContent = "Screen off"; return; }
  const s = top(); box(0, 0, 256, 144, 56);
  box(0, 0, 256, 14, 8); text(s.title.slice(0, 30), 4, 1, 60);
  const clock = new Date().toTimeString().slice(0, 5); text(clock, 222, 1, 48);
  const off = s.chart ? 4 : 0, shown = ROWS - off;
  if (s.chart) {
    box(0, 14, 256, 58, 48); const m = s.max || Math.max(20, ...s.chart.map(v => v ?? 0));
    s.chart.slice(-31).forEach((v, i) => { const h = v == null ? 50 : Math.max(2, Math.round(v / m * 48)); box(4 + i * 8, 68 - h, 6, h, v == null ? 38 : 14); });
  }
  s.first = Math.max(0, Math.min(s.first, s.rows.length - shown));
  if (s.sel < s.first) s.first = s.sel;
  if (s.sel >= s.first + shown) s.first = s.sel - shown + 1;
  s.rows.slice(s.first, s.first + shown).forEach((r, i) => {
    const y = 16 + (i + off) * RH, hot = s.first + i === s.sel && r.go;
    if (hot) box(0, y - 1, 250, RH, 18);
    const rt = r.r ? clean(r.r) : "";
    text(r.t.slice(0, COLS - (rt ? rt.length + 1 : 0)), 4, y, hot ? 62 : r.dim ? 26 : 4);
    if (rt) text(rt, 246 - rt.length * 6, y, hot ? 54 : 15);
  });
  if (s.rows.length > shown) {
    const top0 = 16 + off * RH, H = shown * RH - 2, h = Math.max(8, H * shown / s.rows.length);
    box(252, top0, 3, H, 44); box(252, Math.round(top0 + (H - h) * s.first / (s.rows.length - shown)), 3, Math.round(h), 14);
  }
  box(0, 130, 256, 14, 44); text((s.busy ? s.busy + ".".repeat(Date.now() / 400 % 4 | 0) : s.foot || "").slice(0, 41), 4, 131, 12);
  const now = s.title + "\n" + (s.rows[s.sel]?.go ? s.rows[s.sel].t : s.rows.slice(s.first, s.first + shown).map(r => r.t + " " + (r.r || "")).join("\n"));
  if (now !== spoken) $("say").textContent = spoken = now;
}
function fit() {
  const d = devicePixelRatio || 1, big = innerWidth >= 600 && innerHeight > 560, w = Math.min(cv.parentNode.clientWidth - 8, big ? innerHeight * .5 * 256 / 144 : 528);
  const n = Math.max(1, Math.floor(w * d / 256)); cv.style.width = 256 * n / d + "px"; cv.style.height = 144 * n / d + "px";
}

/* ---------- screens are a stack; each one is a list of rows ---------- */
const stack = [], top = () => stack[stack.length - 1];
const L = (t, r, go) => ({ t: clean(t), r, go });
const P = s => wrap(s).map(t => ({ t }));
function open(def) { const s = { first: 0, sel: 0, rows: [], foot: "", ...def }; stack.push(s); s.start?.(s); draw(); return s; }
function set(s, rows, foot) { s.rows = rows.flat(); s.sel = Math.max(0, s.rows.findIndex(r => r.go)); s.first = 0; if (foot != null) s.foot = foot; draw(); }
function back() { if (stack.length < 2) return; const s = stack.pop(); s.dead = true; s.close?.(); draw(); }
function home() { while (stack.length > 1) back(); }
function move(d) {
  const s = top(), n = s.rows.length; if (!n) return;
  if (!s.rows.some(r => r.go)) { s.first = Math.max(0, s.first + d); s.sel = s.first; }
  else s.sel = Math.abs(d) === 1 ? (s.sel + d + n) % n : Math.max(0, Math.min(n - 1, s.sel + d));
  draw();
}
function ask(label, value, done) {
  $("askl").textContent = label; $("askv").value = value; const d = $("ask");
  d.returnValue = ""; d.onclose = () => { if (d.returnValue === "ok") done($("askv").value.trim()); }; d.showModal(); $("askv").select();
}
$("askx").onclick = () => $("ask").close("");

async function api(tool, args = {}) {
  let r;
  try { r = await fetch("/api/" + tool, { method: "POST", headers: { "X-Token": TOKEN, "Content-Type": "application/json" }, body: JSON.stringify(args) }); }
  catch { throw Error("The Python helper has stopped. Start pocket_one.py again in Termux, then reload."); }
  if (r.status === 403) throw Error("The Python helper restarted. Reload this page.");
  const j = await r.json(); if (j.error) throw Error(j.error); return j;
}
/* Runs work on a screen, shows progress, and drops the answer if the person left. */
async function job(s, busy, fn) {
  if (s.busy) return; s.busy = busy; draw();
  try { await fn(); } catch (e) { if (!s.dead) set(s, P(e.name === "AbortError" ? "Stopped." : e.message || "That did not work."), s.foot); }
  s.busy = ""; draw();
}
const HELP = "This tool needs the Python helper. Run pocket_one.py in Termux and open the address it prints.";
function net(title, o) {
  return () => open({
    title, foot: o.foot || "Run to start",
    start(s) { if (!TOKEN) return set(s, P(HELP), "Web page on its own"); set(s, o.intro ? o.intro() : [], null); if (o.auto) s.run(s); },
    run(s) { if (TOKEN) return job(s, o.busy || "Working", () => o.run(s)); },
    edit: o.edit && (s => TOKEN && !s.busy && o.edit(s))
  });
}
const target = (key, label) => s => ask(label, cfg[key], v => { cfg[key] = v; save(); set(s, [L("Target", v || "not set")], "Run to start"); });
const showTarget = key => () => [L("Target", cfg[key] || "not set"), ...P("Edit changes the target. Run starts.")];

/* ---------- tools ---------- */
const myNet = net("My network", { auto: true, foot: "Run to refresh", async run(s) {
  const j = await api("info"); if (!s.dead) set(s, [L("This phone", j.ip || "offline"), L("Range", j.range || "none"), L("Internet", j.online ? "reachable" : "not reachable"), L("DNS", j.dns ? "working" : "not working"), L("Python", j.python)]);
} });
const portTool = ip => { if (ip) { cfg.lan = ip; save(); } return ports(); };
const devices = net("Find devices", { busy: "Looking", intro: () => P("Checks every address on your Wi-Fi and lists what answers. Use it only on a network you own or manage. Press Run."), async run(s) {
  const j = await api("scan"); if (s.dead) return;
  set(s, j.found.length ? j.found.map(d => L(d.ip, d.me ? "this phone" : (d.name || "unnamed").slice(0, 22), () => portTool(d.ip))) : P("Nothing answered on " + j.range + "."), j.found.length + " found. OK checks its ports");
} });
const ports = net("Port check", { busy: "Checking", intro: showTarget("lan"), edit: target("lan", "Address on your own network"), async run(s) {
  if (!cfg.lan) return s.edit(s);
  const j = await api("ports", { host: cfg.lan }); if (!s.dead) set(s, j.open.length ? j.open.map(p => L(String(p.port), p.name)) : P("None of the " + j.checked + " common ports is open on " + cfg.lan + "."), j.open.length + " of " + j.checked + " ports open");
} });
const ping = net("Ping", { busy: "Pinging", intro: showTarget("host"), edit: target("host", "Site or address, with :port if not 443"), async run(s) {
  if (!cfg.host) return s.edit(s); s.chart = []; set(s, []);
  try {
    for (let i = 0; i < 20 && !s.dead; i++) {
      const j = await api("ping", { host: cfg.host }); if (s.dead) return; s.chart.push(j.ms);
      const ok = s.chart.filter(v => v != null), avg = ok.reduce((a, b) => a + b, 0) / ok.length;
      set(s, [L(cfg.host, j.ms == null ? "no answer" : j.ms.toFixed(0) + " ms"), L("Average", ok.length ? avg.toFixed(0) + " ms" : "none"), L("Low / high", ok.length ? Math.min(...ok).toFixed(0) + " / " + Math.max(...ok).toFixed(0) + " ms" : "none"), L("Lost", s.chart.length - ok.length + " of " + s.chart.length)]);
      await wait(400);
    }
  } catch (e) { s.chart = null; throw e; }
  s.foot = "Done. Run to repeat";
} });
const dns = net("DNS lookup", { intro: showTarget("host"), edit: target("host", "Site or address"), async run(s) {
  const j = await api("dns", { host: cfg.host }); if (!s.dead) set(s, [L(cfg.host, j.ms.toFixed(0) + " ms"), ...j.addresses.map(a => L(a)), ...(j.name ? [L("Name"), ...P(j.name)] : [])]);
} });
const cert = net("Site certificate", { intro: showTarget("host"), edit: target("host", "Site"), async run(s) {
  const j = await api("cert", { host: cfg.host }); if (!s.dead) set(s, [L(cfg.host, "trusted"), L("Expires", j.expires), L("Days left", String(j.days)), L("Issued by"), ...P(j.issuer), L("Connection", j.version)]);
} });
const age = n => n == null ? "" : n < 90 ? n + "s ago" : Math.round(n / 60) + " min ago";
const SAFE = { "Open": "Wi-Fi does not encrypt this network. Others nearby can see unencrypted traffic.", "WEP (broken)": "WEP is broken. If this is yours, switch to WPA2 or WPA3.", "WPA (old)": "The first WPA is outdated. If this is yours, switch to WPA2 or WPA3." };
const wifiOne = n => () => open({ title: "Network", foot: "Back to the list", start(s) { set(s, [L((n.ssid || "hidden").slice(0, 26), n.rssi + " dBm"), L("Security", n.security), L("Band", n.band + " GHz"), L("Channel", n.channel + ", " + n.width + " MHz wide"), L("Router ID", n.bssid), L("WPS pairing", n.wps ? "on" : "off"), L("Last seen", age(n.age)), ...(SAFE[n.security] ? P(SAFE[n.security]) : n.wps ? P("If this is yours, turn WPS off unless you use it.") : [])]); } });
const wifi = net("Wi-Fi nearby", { auto: true, busy: "Reading", async run(s) {
  const j = await api("wifi"); if (s.dead) return;
  set(s, j.networks.length ? j.networks.map(n => L((n.ssid || "hidden").slice(0, 18), n.security + " " + n.rssi, wifiOne(n))) : P("Android listed no networks. Turn Wi-Fi and Location on, open the phone's Wi-Fi settings once, then Run."), j.networks.length ? j.networks.length + " networks, scanned " + age(j.age) : "Run to refresh");
} });
const chans = net("Wi-Fi channels", { auto: true, busy: "Reading", foot: "Run to refresh", async run(s) {
  const j = await api("wifi"), by = {}; if (s.dead) return;
  for (const n of j.networks) (by[n.band + " GHz channel " + n.channel] ??= []).push(n.rssi);
  const rows = Object.entries(by).sort((a, b) => parseFloat(a[0]) - parseFloat(b[0]) || a[0].split(" ")[3] - b[0].split(" ")[3]).map(([k, v]) => L(k, v.length + (v.length > 1 ? " networks" : " network")));
  set(s, rows.length ? [...(j.best ? P("Quietest 2.4 GHz channel for your router: " + j.best) : []), ...rows] : P("Android listed no networks. Open the phone's Wi-Fi settings once, then Run."));
} });
const meter = net("Signal meter", { auto: true, busy: "Measuring", async run(s) {
  s.chart = []; s.max = 70; set(s, []);
  try {
    for (let i = 0; i < 600 && !s.dead; i++) {
      const j = await api("signal"); if (s.dead) return; s.chart.push(Math.max(0, Math.min(70, j.rssi + 100))); s.chart = s.chart.slice(-31);
      set(s, [L((j.ssid || "This Wi-Fi").slice(0, 26), j.rssi + " dBm"), L("Quality", j.rssi >= -55 ? "excellent" : j.rssi >= -67 ? "good" : j.rssi >= -75 ? "weak" : "poor"), L("Link speed", j.speed > 0 ? j.speed + " Mbps" : "not shared"), L("Channel", j.channel + ", " + j.band + " GHz")]);
      await wait(500);
    }
  } catch (e) { s.chart = null; throw e; }
  s.foot = "Done. Run to repeat";
} });
const wake = net("Wake a computer", { intro: () => [L("MAC", cfg.mac || "not set"), ...P("Wakes a sleeping computer that has Wake-on-LAN turned on. Edit sets its MAC address. Run sends.")], edit: s => ask("MAC address of the computer", cfg.mac, v => { cfg.mac = v; save(); set(s, [L("MAC", v)], "Run to send"); }), async run(s) {
  if (!cfg.mac) return s.edit(s);
  await api("wake", { mac: cfg.mac }); if (!s.dead) set(s, [L("Sent to", cfg.mac), ...P("Computers do not reply to this, so check that it woke.")]);
} });

const needNfc = () => { if (!("NDEFReader" in window)) throw Error(isSecureContext ? "NFC needs Chrome on an Android phone that has NFC." : "NFC needs the address that pocket_one.py prints, opened in Chrome on Android."); };
const nfcErr = e => e.name === "NotAllowedError" || e.name === "SecurityError" ? Error("NFC was not allowed here. Use the address pocket_one.py prints and allow NFC when Chrome asks.") : e.name === "NotReadableError" ? Error("Could not use NFC. Check it is turned on in the phone settings.") : e;
const b64 = d => btoa(String.fromCharCode(...new Uint8Array(d.buffer, d.byteOffset, d.byteLength))), unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const keep = r => ({ type: r.recordType, media: r.mediaType || "", enc: r.encoding || "", lang: r.lang || "", id: r.id || "", data: r.data ? b64(r.data) : "" });
const words = r => { try { return new TextDecoder(r.type === "text" ? r.enc || "utf-8" : "utf-8").decode(unb64(r.data)); } catch { return ""; } };
const tagRows = rs => rs.length ? rs.flatMap(r => { const t = words(r); return [L(r.type === "mime" ? "File" : r.type === "url" ? "Link" : r.type === "text" ? "Text" : "Record", r.type === "mime" ? r.media.slice(0, 28) : ["url", "text"].includes(r.type) ? "" : r.type), ...(t ? P(t.slice(0, 600)) : [])]; }) : [L("The tag is empty")];
/* Chrome wants links as strings and everything else as bytes. */
const toWrite = rs => rs.map(r => {
  if (r.type === "smart-poster") throw Error("This tag holds a smart poster record, which this app cannot copy.");
  const o = { recordType: r.type }; if (r.id) o.id = r.id;
  if (r.type === "empty") return { recordType: "empty" };
  o.data = r.type === "url" || r.type === "absolute-url" ? words(r) : unb64(r.data);
  if (r.type === "mime") o.mediaType = r.media; if (r.type === "text") { o.encoding = r.enc || "utf-8"; o.lang = r.lang || "en"; }
  return o;
});
const nfcRead = () => open({ title: "Read tag", foot: "Run to start", start(s) { s.run(s); }, close() { this.ac?.abort(); }, run(s) {
  return job(s, "Starting NFC", async () => {
    needNfc(); s.ac?.abort(); s.ac = new AbortController(); const r = new NDEFReader();
    r.onreadingerror = () => !s.dead && set(s, P("The phone sees a card, but Chrome cannot read it. It may be a bank, transit or access card, or MIFARE Classic. The free MIFARE Classic Tool app can check for MIFARE Classic."), "Hold another tag to read it");
    r.onreading = e => {
      if (s.dead) return; const recs = [...e.message.records].map(keep), id = e.serialNumber || "";
      set(s, [L("Save this tag", "", () => ask("Name for this tag", "Tag " + (cfg.tags.length + 1), v => {
        cfg.tags.push({ name: v || "Tag", id, recs }); const ok = save(); if (!ok) cfg.tags.pop(); s.foot = ok ? "Saved in Saved tags" : "Not saved. Browser storage is full"; draw(); })),
        L("ID", id.length < 34 ? id || "not given" : id.slice(0, 33)), ...tagRows(recs)], "Hold another tag to read it"); navigator.vibrate?.(60);
    };
    try { await r.scan({ signal: s.ac.signal }); } catch (e) { throw nfcErr(e); }
    if (!s.dead) set(s, P("Hold a tag against the back of the phone."), "Listening");
  });
} });
const burn = (s, make) => job(s, "Hold a tag to the phone", async () => {
  needNfc(); const records = make(); s.ac = new AbortController();
  try { await new NDEFReader().write({ records }, { signal: s.ac.signal }); } catch (e) { throw e.name === "NetworkError" ? Error("The tag did not accept it. It may be locked, too small, or moved too soon. Run tries again.") : nfcErr(e); }
  if (!s.dead) set(s, P("Written. Use Read tag to check it.")); navigator.vibrate?.(60);
});
const nfcWrite = () => open({ title: "Write tag", foot: "Run to write", start(s) { set(s, [...P(cfg.tag || "Nothing to write"), ...P("Edit changes the text or link. Run writes it and replaces what is on the tag.")]); },
  close() { this.ac?.abort(); }, edit(s) { if (!s.busy) ask("Text or link for the tag", cfg.tag, v => { cfg.tag = v; save(); set(s, P(v)); }); },
  run(s) { if (!cfg.tag || cfg.tag === "https://") return s.edit(s); return burn(s, () => [{ recordType: /^https?:\/\//.test(cfg.tag) ? "url" : "text", data: cfg.tag }]); } });
const savedTag = (list, tag) => () => open({ title: "Saved tag", foot: "Edit renames it", start(s) { this.show(s); },
  show(s) { let sure = false; set(s, [L(tag.name.slice(0, 38)), L("Copy to another tag", "", () => open({ title: "Copy tag", foot: "Run to write", close() { this.ac?.abort(); }, start(c) { set(c, P("Run copies \"" + tag.name + "\" and replaces what is on the other tag. The contents are copied, not the ID.")); }, run: c => burn(c, () => toWrite(tag.recs)) })),
    L("Delete", "", () => { if (!sure) { sure = true; s.foot = "Press again to delete"; return draw(); } cfg.tags.splice(cfg.tags.indexOf(tag), 1); save(); back(); list.fill(list); }), L("Original ID", (tag.id || "not given").slice(0, 26)), ...tagRows(tag.recs)], "Edit renames it"); },
  edit(s) { ask("Name for this tag", tag.name, v => { tag.name = v || tag.name; save(); s.show(s); list.fill(list); }); } });
const saved = () => open({ title: "Saved tags", foot: "Kept in this browser", start(s) { s.fill(s); }, fill(s) { set(s, cfg.tags.length ? cfg.tags.map(t => L(t.name.slice(0, 30), "", savedTag(s, t))) : P("No saved tags yet. Read a tag, then choose Save this tag.")); } });

/* ---------- Bluetooth: pick a device, then walk its services ---------- */
const SVC = { 0x1800: "Device name", 0x1801: "Service changes", 0x1802: "Alert", 0x1803: "Link loss", 0x1804: "Signal power", 0x1805: "Clock", 0x1809: "Thermometer", 0x180a: "Device details", 0x180d: "Heart rate", 0x180f: "Battery", 0x1810: "Blood pressure", 0x1814: "Running", 0x1816: "Cycling", 0x1818: "Cycling power", 0x181a: "Environment", 0x181b: "Body composition", 0x181d: "Weight", 0x1822: "Oximeter", 0x1826: "Fitness machine", 0xffe0: "Serial (HM-10)", 0xfff0: "Maker's own FFF0", 0xfe59: "Firmware update" };
const LONG = { "6e400001-b5a3-f393-e0a9-e50e24dcca9e": "Serial (Nordic)", "8fe5b3d5-2e7f-4a98-2a48-7acc60fe0000": "Serial (Flipper Zero)" };
const CHR = { "2a00": "Name", "2a01": "Appearance", "2a19": "Battery level", "2a24": "Model", "2a25": "Serial number", "2a26": "Firmware", "2a27": "Hardware", "2a28": "Software", "2a29": "Maker", "2a37": "Heart rate", "2a6e": "Temperature", "2a6f": "Humidity" };
const short = u => /^0000....-0000-1000-8000-00805f9b34fb$/.test(u) ? u.slice(4, 8) : u, svcName = u => LONG[u] || SVC[parseInt(short(u), 16)] || short(u).slice(0, 36), chrName = u => CHR[short(u)] || short(u).slice(0, 22);
const hex = v => [...new Uint8Array(v.buffer, v.byteOffset, v.byteLength)].map(b => b.toString(16).padStart(2, "0")).join(" ");
const shown = (u, v) => { if (short(u) === "2a19" && v.byteLength) return P(v.getUint8(0) + "%"); const t = new TextDecoder().decode(v).replace(/\0+$/, ""); return [...P(hex(v) || "empty"), ...(t && /^[\x20-\x7e\s]+$/.test(t) ? P('"' + t.replace(/\s+/g, " ") + '"') : [])]; };
const bleErr = e => Error(e.name === "NetworkError" ? "The device disconnected. Go back and Run again." : e.name === "NotSupportedError" || e.name === "SecurityError" ? "The device or Chrome does not allow that." : e.message || "That did not work.");
const bleChar = c => () => { const q = c.properties, w = q.write || q.writeWithoutResponse; return open({ title: chrName(c.uuid), foot: [q.read && "Run reads", w && "Edit sends"].filter(Boolean).join(", ") || "Live values only",
  start(s) { s.live = []; if (q.read) s.run(s); else set(s, P(q.notify || q.indicate ? "Waiting for the device to send values." : "This value can only be written."));
    if (q.notify || q.indicate) { s.on = e => { if (s.dead) return; s.live.unshift(hex(e.target.value).slice(0, 38)); s.live.length = Math.min(s.live.length, 20); set(s, [L("Live values"), ...s.live.map(v => L(v))]); }; c.addEventListener("characteristicvaluechanged", s.on); c.startNotifications().catch(() => { if (!s.dead) { s.foot = "Live values not allowed"; draw(); } }); } },
  close() { if (this.on) { c.removeEventListener("characteristicvaluechanged", this.on); c.stopNotifications().catch(() => {}); } },
  run(s) { if (q.read) return job(s, "Reading", async () => { let v; try { v = await c.readValue(); } catch (e) { throw bleErr(e); } if (!s.dead) set(s, shown(c.uuid, v)); }); },
  edit(s) { if (w && !s.busy) ask("Text to send, or hex such as 0x01ff", "", v => job(s, "Sending", async () => {
    const h = v.match(/^0x([0-9a-f\s]+)$/i)?.[1].replace(/\s/g, ""); if (/^0x/i.test(v) && (!h || h.length % 2)) throw Error("Hex needs pairs of digits, such as 0x01ff.");
    const d = h ? Uint8Array.from(h.match(/../g), x => parseInt(x, 16)) : new TextEncoder().encode(v);
    try { await (q.write ? c.writeValueWithResponse(d) : c.writeValueWithoutResponse(d)); } catch (e) { throw bleErr(e); } if (!s.dead) set(s, [L("Sent"), ...P(v)]); })); } }); };
const bleSvc = v => () => open({ title: svcName(v.uuid), foot: "OK opens a value", start(s) { s.run(s); }, run(s) { return job(s, "Reading", async () => {
  let cs; try { cs = await v.getCharacteristics(); } catch (e) { throw bleErr(e); }
  if (!s.dead) set(s, cs.map(c => { const q = c.properties; return L(chrName(c.uuid), [q.read && "read", (q.write || q.writeWithoutResponse) && "write", (q.notify || q.indicate) && "live"].filter(Boolean).join(" "), bleChar(c)); })); }); } });
const ble = () => open({ title: "Bluetooth device", foot: "Run to choose a device", start(s) { set(s, P("Pick a nearby Bluetooth Low Energy device to see its services, read values and send data. Edit adds a service ID that a maker uses privately.")); }, close() { this.dev?.gatt.disconnect(); },
  edit(s) { if (!s.busy) ask("Extra service ID (full UUID)", cfg.uuid, v => { v = v.toLowerCase(); if (v && !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v)) return set(s, P("A full ID looks like 6e400001-b5a3-f393-e0a9-e50e24dcca9e.")); cfg.uuid = v; save(); set(s, P(v ? "Added. Run to choose a device." : "Removed.")); }); },
  run(s) { return job(s, "Connecting", async () => {
    if (!navigator.bluetooth) throw Error("Bluetooth needs Chrome on Android, at the address pocket_one.py prints.");
    s.dev?.gatt.disconnect(); let d; try { d = await navigator.bluetooth.requestDevice({ acceptAllDevices: true, optionalServices: [...Object.keys(SVC).map(Number), ...Object.keys(LONG), ...(cfg.uuid ? [cfg.uuid] : [])] }); }
    catch (e) { throw Error(e.name === "NotFoundError" ? "No device was chosen. Check Bluetooth is on, then Run again." : "Bluetooth was not allowed here. Use the address pocket_one.py prints."); }
    s.dev = d; let list = [];
    d.addEventListener("gattserverdisconnected", () => { if (!s.dead && s.dev === d) { s.foot = "Disconnected. Run to choose again"; draw(); } });
    try { await d.gatt.connect(); if (s.dead) return d.gatt.disconnect(); list = await d.gatt.getPrimaryServices(); } catch (e) { if (e.name !== "NotFoundError") throw bleErr(e); }
    if (!s.dead) set(s, [L((d.name || "unnamed").slice(0, 38)), ...(list.length ? list.map(v => L(svcName(v.uuid), "", bleSvc(v))) : P("Connected, but it shares no services this app knows. Edit can add its service ID."))], "Connected. OK opens a service");
  }); } });

const serial = () => open({ title: "USB serial", foot: "Run to connect", start(s) { set(s, [L("Speed", cfg.baud + " baud"), ...P("A terminal for boards such as Arduino, ESP32 or Pico on a USB cable. Edit sets the speed, then sends lines once connected.")]); },
  close() { this.stop = true; this.reader?.cancel().catch(() => {}); },
  edit(s) {
    if (s.port) ask("Line to send", "", async v => { try { const w = s.port.writable.getWriter(); await w.write(new TextEncoder().encode(v + "\r\n")); w.releaseLock(); s.add("> " + v + "\n"); } catch { s.add("[not sent]\n"); } });
    else if (!s.busy) ask("Speed in baud", cfg.baud, v => { if (+v > 0) { cfg.baud = String(+v); save(); } set(s, [L("Speed", cfg.baud + " baud")]); });
  },
  async run(s) {
    if (s.port || s.busy) return; let port;
    await job(s, "Connecting", async () => {
      if (!navigator.serial) throw Error("USB serial needs Chrome 148 or newer on Android, at the address pocket_one.py prints.");
      try { port = await navigator.serial.requestPort(); } catch { throw Error("No port was chosen. Plug the board in, then Run again."); }
      try { await port.open({ baudRate: +cfg.baud }); } catch { port = null; throw Error("Could not open that port. Another app may be using it."); }
    });
    if (!port) return; if (s.dead) return port.close();
    s.port = port; s.lines = [""];
    s.add = t => { if (s.dead) return; const parts = t.replace(/\r/g, "").split("\n"); s.lines[s.lines.length - 1] += parts.shift(); s.lines.push(...parts); s.lines = s.lines.slice(-200); s.rows = s.lines.flatMap(P); s.first = s.sel = Math.max(0, s.rows.length - ROWS); draw(); };
    s.foot = "Connected. Edit sends a line"; s.rows = []; draw(); const dec = new TextDecoder();
    try { while (!s.stop) { s.reader = port.readable.getReader(); if (s.stop) s.reader.cancel(); try { const { value, done } = await s.reader.read(); if (done) break; s.add(dec.decode(value, { stream: true })); } finally { s.reader.releaseLock(); } } } catch {}
    s.port = null; s.foot = "Disconnected. Run to reconnect"; port.close().catch(() => {}); draw();
  } });

const phone = () => open({ title: "This phone", foot: "Run to refresh", start(s) { s.run(s); }, run(s) { return job(s, "Reading", async () => {
  let b = null; try { b = await navigator.getBattery?.(); } catch {}
  const c = navigator.connection, yes = v => v ? "yes" : "no";
  if (!s.dead) set(s, [L("Battery", b ? Math.round(b.level * 100) + "%" + (b.charging ? ", charging" : "") : "not shared"), L("Connection", navigator.onLine ? c?.type || c?.effectiveType || "online" : "offline"), L("Screen", `${Math.round(screen.width * devicePixelRatio)} x ${Math.round(screen.height * devicePixelRatio)}`), L("Processor threads", String(navigator.hardwareConcurrency || "not shared")), L("NFC in browser", yes("NDEFReader" in window)), L("Bluetooth in browser", yes(navigator.bluetooth)), L("USB serial in browser", yes(navigator.serial)), L("Python helper", yes(TOKEN))]);
}); } });
const say = (title, body) => () => open({ title, foot: "Back to return", start(s) { set(s, P(body)); } });
const about = say("About", "Pocket One is an unofficial fan project inspired by the Flipper Zero and Flipper One. It is not made or endorsed by Flipper Devices, and does not run their software. Keys: Run starts, Edit changes the target, View changes the screen colour, Esc goes home.");
const zero = () => open({ title: "Flipper Zero compared", foot: "OK explains", rows: [
  L("Standard NFC tags", "yes", say("Standard NFC tags", "Read, write, save and copy NDEF tags, such as NTAG stickers. A copy has the same contents but keeps its own ID.")),
  L("MIFARE Classic", "other app", say("MIFARE Classic", "Chrome and Python cannot reach these cards. Use the free MIFARE Classic Tool app if the phone's NFC chip supports them. You need the card's keys.")),
  L("Acting as a card", "no", say("Acting as a card", "Chrome cannot make the phone pretend to be a card. Use Samsung Wallet for cards it supports.")),
  L("Bluetooth LE", "yes", say("Bluetooth LE", "Connect to a device, browse its services, read, send and watch live values. It cannot listen in on other devices.")),
  L("125 kHz fobs", "no", say("125 kHz fobs", "Phone NFC works at 13.56 MHz, so it cannot see these fobs at all.")),
  L("Sub-GHz remotes", "no", say("Sub-GHz remotes", "Garage and gate remotes use 315 to 915 MHz radio. Apps have no such radio to use on a phone.")),
  L("Infrared", "no", say("Infrared", "The Z Fold7 specifications list no infrared port. A USB-C infrared adapter with its own app would be needed.")),
  L("iButton keys", "no", say("iButton keys", "These need metal contact pins that a phone does not have.")),
  L("GPIO pins", "USB board", say("GPIO pins", "Plug in a board such as a Pico or ESP32 and talk to it with USB serial. The board supplies the pins."))] });
const py = TOKEN ? "" : "needs Python";
const menu = (title, rows) => () => open({ title, foot: "OK opens", rows });
open({ title: "Pocket One", foot: TOKEN ? "Python helper connected" : "Web page only, no network tools", rows: [
  L("NFC tags", "", menu("NFC tags", [L("Read tag", "", nfcRead), L("Saved tags", "", saved), L("Write tag", "", nfcWrite)])),
  L("Bluetooth", "", ble),
  L("Wi-Fi", py, menu("Wi-Fi", [L("Wi-Fi nearby", py, wifi), L("Wi-Fi channels", py, chans), L("Signal meter", py, meter)])),
  L("Network", py, menu("Network", [L("My network", py, myNet), L("Find devices", py, devices), L("Port check", py, () => ports()), L("Ping", py, ping), L("DNS lookup", py, dns), L("Site certificate", py, cert), L("Wake a computer", py, wake)])),
  L("USB serial", "", serial), L("This phone", "", phone), L("Flipper Zero compared", "", zero), L("About", "", about)] });

/* ---------- keys ---------- */
function key(k) {
  if (k === "power") { on = !on; return draw(); }
  if (!on) { on = true; return draw(); }
  const s = top(), r = s.rows[s.sel];
  if (k === "up") move(-1); else if (k === "down") move(1); else if (k === "left") move(-ROWS); else if (k === "right") move(ROWS);
  else if (k === "back") back(); else if (k === "esc") home();
  else if (k === "view") { const k = Object.keys(LOOKS); cfg.look = k[(k.indexOf(cfg.look) + 1) % k.length]; save(); draw(); }
  else if (k === "edit") s.edit?.(s);
  else if (k === "run") s.run ? s.run(s) : r?.go?.();
  else if (k === "ok") r?.go ? r.go() : s.run?.(s);
}
document.querySelectorAll("[data-k]").forEach(b => b.addEventListener("click", () => { navigator.vibrate?.(8); key(b.dataset.k); }));
const KEYS = { ArrowUp: "up", ArrowDown: "down", ArrowLeft: "left", ArrowRight: "right", Enter: "ok", Escape: "esc", Backspace: "back", r: "run", e: "edit", v: "view" };
addEventListener("keydown", e => { if ($("ask").open || e.ctrlKey || e.metaKey || e.altKey || (e.key === "Enter" && e.target.closest("button")) || !KEYS[e.key]) return; e.preventDefault(); key(KEYS[e.key]); });
let drag = null, dragged = false;
cv.addEventListener("pointerdown", e => { drag = e.clientY; dragged = false; });
cv.addEventListener("pointermove", e => {
  if (drag == null || !on) return; const step = RH * cv.clientHeight / 144, n = Math.trunc((drag - e.clientY) / step);
  if (n) { const s = top(), max = Math.max(0, s.rows.length - (s.chart ? 4 : ROWS)); drag -= n * step; dragged = true; s.first = Math.max(0, Math.min(max, s.first + n)); s.sel = Math.max(s.first, Math.min(s.first + (s.chart ? 3 : ROWS - 1), s.sel)); draw(); }
});
for (const n of ["pointerup", "pointercancel"]) addEventListener(n, () => drag = null);
cv.addEventListener("click", e => {
  if (dragged) return; if (!on) return key("ok");
  const s = top(), y = e.offsetY * 144 / cv.clientHeight, i = Math.floor((y - 15) / RH) - (s.chart ? 4 : 0);
  if (y >= 15 && y < 128 && i >= 0 && s.rows[s.first + i]?.go) { s.sel = s.first + i; draw(); s.rows[s.sel].go(); }
});
addEventListener("resize", fit); fit(); draw();
setInterval(() => { if (top().busy || new Date().getSeconds() === 0) draw(); }, 400);
}
</script>
</body>
</html>
"""

if __name__ == "__main__":
    main()
