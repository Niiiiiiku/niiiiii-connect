#!/usr/bin/env python3
"""Niiiiii Connect для Linux и macOS: подписки, серверы, пинг, подключение через ядро Xray, прокси системы, режим TUN.
Только стандартная библиотека Python 3.8+. Окно — страница в браузере на 127.0.0.1 (ссылка с ключом, другим сайтам закрыта).
Данные: ~/.local/share/niiiiii-connect (Linux), ~/Library/Application Support/Niiiiii Connect (macOS).
Запуск: python3 niiiiii_connect.py [--no-browser] [--port N]"""
import base64, hashlib, json, os, platform, re, secrets, shutil, signal, socket, subprocess, sys, threading, time, urllib.parse, urllib.request, uuid, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VER = "1.4.2"
MAC = sys.platform == "darwin"
HOME = os.path.expanduser("~")
DATA = os.environ.get("NC_DATA") or (os.path.join(HOME, "Library/Application Support/Niiiiii Connect") if MAC else os.path.join(os.environ.get("XDG_DATA_HOME", HOME + "/.local/share"), "niiiiii-connect"))
APPDIR = os.path.dirname(os.path.abspath(__file__))
OS_NAME = "macOS" if MAC else "Linux"
LINK = re.compile(r"^(vless|vmess|trojan|ss|hysteria2|hy2)://", re.I)
MANUAL = "manual"


def P(*a): return os.path.join(DATA, *a)


def jload(name, d):
    try:
        with open(P(name), encoding="utf-8") as f: return json.load(f)
    except (OSError, ValueError): return d


def jsave(name, v):
    t = P(name + ".t")
    with open(t, "w", encoding="utf-8") as f: f.write(json.dumps(v, ensure_ascii=False, indent=1))
    os.chmod(t, 0o600); os.replace(t, P(name))


def b64(s):
    s = s.strip().replace("-", "+").replace("_", "/").replace("\r", "").replace("\n", "")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def now(): return int(time.time() * 1000)


LOG_MAX = 512 * 1024


def rotate(name):
    """21.12: журналы росли без предела; больше 512 КБ — прошлая часть остаётся в name.1"""
    try:
        if os.path.getsize(P(name)) > LOG_MAX: os.replace(P(name), P(name + ".1"))
    except OSError: pass


def tail(name, size=64 * 1024):
    """конец файла без чтения его целиком"""
    try:
        with open(P(name), "rb") as f:
            f.seek(0, 2); f.seek(max(0, f.tell() - size)); return f.read().decode("utf-8", "replace")
    except OSError: return ""


LOGM = []                     # 1.2.0: последние 500 записей программы {t, lv, src, m}; lv: e ошибки, w важное, i всё, d отладка
LOGL = threading.Lock()


def log(*a, lv="i"):
    m = " ".join(map(str, a)); rotate("app.log")
    with LOGL:
        LOGM.append({"t": now(), "lv": lv, "src": "app", "m": m}); del LOGM[:-500]
    try:
        with open(P("app.log"), "a", encoding="utf-8") as f: f.write(time.strftime("%d.%m %H:%M:%S ") + m + "\n")
    except OSError: pass


# ---------------- ссылки → исходящий Xray (как Core.cs на Windows) ----------------
def outbound(link):
    name = ""
    if "#" in link: link, frag = link.split("#", 1); name = urllib.parse.unquote(frag.replace("+", "%20")).strip()
    m = re.match(r"^([a-zA-Z0-9]+)://(.*)$", link)
    if not m: raise ValueError("не ссылка")
    sch, rest = m[1].lower(), m[2]
    if sch == "vmess":
        v = json.loads(b64(rest).decode())
        name = name or str(v.get("ps", ""))
        q = {"type": str(v.get("net", "")), "headerType": str(v.get("type", "")), "host": str(v.get("host", "")), "path": str(v.get("path", "")),
             "security": str(v.get("tls", "")), "sni": str(v.get("sni", "")), "alpn": str(v.get("alpn", "")), "fp": str(v.get("fp", ""))}
        if q["type"] == "grpc": q["serviceName"] = q["path"]
        return {"protocol": "vmess", "settings": {"vnext": [{"address": str(v.get("add", "")), "port": port(v.get("port")),
                "users": [{"id": str(v.get("id", "")), "alterId": int(v.get("aid") or 0), "security": str(v.get("scy") or "auto")}]}]},
                "streamSettings": stream(q, "none")}, name
    query = ""
    if "?" in rest: rest, query = rest.split("?", 1)
    rest = rest.rstrip("/"); user = ""
    if "@" in rest: user, rest = rest.rsplit("@", 1); user = urllib.parse.unquote(user)
    elif sch == "ss": dec = b64(rest).decode(); user, rest = dec.rsplit("@", 1)
    if rest.startswith("["): e = rest.index("]"); host, prt = rest[1:e], port(rest[e + 1:].lstrip(":"))
    else: host, _, p = rest.rpartition(":") if ":" in rest else (rest, "", "443"); prt = port(p)
    q = {urllib.parse.unquote(k): urllib.parse.unquote(v) for k, _, v in (x.partition("=") for x in query.split("&") if x)}       # «+» в значениях (ключи base64) не пробел
    q = {k.lower() if k.lower() in ("type", "security", "sni", "fp", "pbk", "sid", "spx", "flow", "path", "host", "mode", "alpn") else k: v for k, v in q.items()}
    name = name or host
    if sch == "vless":
        u = {"id": user, "encryption": q.get("encryption", "none") or "none"}
        if q.get("flow"): u["flow"] = q["flow"]
        return {"protocol": "vless", "settings": {"vnext": [{"address": host, "port": prt, "users": [u]}]}, "streamSettings": stream(q, "none")}, name
    if sch == "trojan":
        return {"protocol": "trojan", "settings": {"servers": [{"address": host, "port": prt, "password": user}]}, "streamSettings": stream(q, "tls")}, name
    if sch == "ss":
        mp = user if ":" in user else b64(user).decode(); meth, _, pw = mp.partition(":")
        return {"protocol": "shadowsocks", "settings": {"servers": [{"address": host, "port": prt, "method": meth, "password": pw}]}, "streamSettings": stream(q, "none")}, name
    if sch in ("hysteria2", "hy2"):
        tls = {"serverName": q.get("sni") or host, "alpn": ["h3"]}
        if q.get("insecure") == "1": tls["allowInsecure"] = True
        if q.get("pinSHA256"): tls["pinnedPeerCertSha256"] = q["pinSHA256"]
        st = {"network": "hysteria", "security": "tls", "tlsSettings": tls, "hysteriaSettings": {"version": 2, "auth": user}}
        if q.get("obfs") == "salamander": st["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": q.get("obfs-password", "")}}]}
        return {"protocol": "hysteria", "settings": {"address": host, "port": prt, "version": 2}, "streamSettings": st}, name
    raise ValueError("протокол не поддерживается: " + sch)


def port(s):
    try: return int(str(s).strip())
    except (TypeError, ValueError): return 443


def stream(q, dsec):
    net = q.get("type") or "tcp"; net = "xhttp" if net == "splithttp" else net
    sec = q.get("security") or dsec; path, host = q.get("path", ""), q.get("host", "")
    s = {"network": net, "security": sec}
    if net in ("tcp", "raw") and q.get("headerType") == "http":
        s["tcpSettings"] = {"header": {"type": "http", "request": {"path": [path or "/"], "headers": {"Host": [host]}}}}
    elif net == "ws": s["wsSettings"] = {"path": path or "/", "host": host}
    elif net == "httpupgrade": s["httpupgradeSettings"] = {"path": path or "/", "host": host}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": q.get("serviceName", ""), "multiMode": q.get("mode") == "multi"}
        if q.get("authority"): s["grpcSettings"]["authority"] = q["authority"]
    elif net == "xhttp":
        x = {"path": path or "/", "mode": q.get("mode") or "auto"}
        if host: x["host"] = host
        if q.get("extra"):
            try: x["extra"] = json.loads(q["extra"])
            except ValueError: pass
        s["xhttpSettings"] = x
    elif net in ("kcp", "mkcp"): s["network"] = "kcp"; s["kcpSettings"] = {"header": {"type": q.get("headerType") or "none"}, "seed": q.get("seed", "")}
    if sec == "tls":
        t = {"serverName": q.get("sni") or host, "fingerprint": q.get("fp") or "chrome"}
        if q.get("alpn"): t["alpn"] = q["alpn"].split(",")
        if q.get("allowInsecure") == "1" or q.get("insecure") == "1": t["allowInsecure"] = True
        if q.get("pcs"): t["pinnedPeerCertSha256"] = q["pcs"]
        if q.get("ech"): t["echConfigList"] = q["ech"]
        s["tlsSettings"] = t
    elif sec == "reality":
        t = {"serverName": q.get("sni", ""), "fingerprint": q.get("fp") or "chrome", "publicKey": q.get("pbk", ""), "shortId": q.get("sid", "")}
        if q.get("spx"): t["spiderX"] = q["spx"]
        if q.get("pqv"): t["mldsa65Verify"] = q["pqv"]
        s["realitySettings"] = t
    return s


def kind(c):
    o = next((x for x in c.get("outbounds", []) if isinstance(x, dict) and x.get("protocol") not in ("freedom", "blackhole", "dns")), None)
    if not o: return ""
    p = o.get("protocol", ""); ss = o.get("streamSettings") or {}
    n = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks", "hysteria": "Hysteria 2", "wireguard": "WireGuard"}.get(p, p)
    if p != "hysteria" and ss.get("security") == "reality": n += " Reality"
    elif p != "hysteria" and ss.get("security") == "tls": n += " TLS"
    net = ss.get("network", "")
    if net and net not in ("tcp", "raw", "hysteria"): n += " · " + net
    return n


def entry(c):
    for o in c.get("outbounds", []):
        s = (o or {}).get("settings") or {}
        v = (s.get("vnext") or s.get("servers") or [s])[0]
        if isinstance(v, dict) and v.get("address"): return str(v["address"]), port(v.get("port"))
    return "", 0


def ends(x, tcp=False):
    # 13.12: пинг (tcp) — без входов Hysteria/WireGuard/TUIC и kcp/quic: они на UDP, а TCP-стук на их порт (8443) защита входа (vpn_guard «many ports») считает сканированием и банит адрес на час
    """13.12 (владелец: «должен брать пинг текущего сервера»): все входы сервера из JSON (у Niiiiii VPS — МСК и НСК); пинг — лучший"""
    r = []
    for o in ((x.get("json") or {}).get("outbounds") or []):
        if not isinstance(o, dict) or o.get("protocol") in ("freedom", "blackhole", "dns", "loopback"): continue
        if tcp and (o.get("protocol") in ("hysteria", "hysteria2", "wireguard", "tuic") or (o.get("streamSettings") or {}).get("network") in ("kcp", "quic", "hysteria")): continue
        s = o.get("settings") or {}
        for v in (s.get("vnext") or []) + (s.get("servers") or []) or [s]:
            if isinstance(v, dict) and v.get("address") and (str(v["address"]), port(v.get("port"))) not in r: r.append((str(v["address"]), port(v.get("port"))))
    if not r and x.get("host") and tcp and re.search("hysteria|tuic|wireguard", str(x.get("kind", "")), re.I): return [(x.get("host"), 443)]     # UDP-сервер: стук на 443, не на его порт
    return r or ([(x.get("host"), x.get("port"))] if x.get("host") else [])


def uniq(n, have):
    if n not in have: return n
    i = 2
    while f"{n} {i}" in have: i += 1
    return f"{n} {i}"


def parse(sub, body):
    body = (body or "").strip().lstrip("﻿"); out = []
    if body[:1] in "[{":
        try: o = json.loads(body)
        except ValueError: return out
        for c in ([o] if isinstance(o, dict) else o):
            if not isinstance(c, dict) or "outbounds" not in c: continue
            nm = uniq(str(c.get("remarks") or f"Сервер {len(out) + 1}"), {x["name"] for x in out})
            h, p = entry(c); out.append({"sub": sub, "name": nm, "json": c, "kind": kind(c), "host": h, "port": p})
        return out
    text = body
    if "://" not in body:
        try: text = b64(body).decode()
        except (ValueError, UnicodeDecodeError): return out
    for line in text.splitlines():
        line = line.strip()
        if not LINK.match(line): continue
        try: ob, nm = outbound(line)
        except Exception: continue
        c = {"outbounds": [ob]}; h, p = entry(c)
        out.append({"sub": sub, "name": uniq(nm or "Сервер", {x["name"] for x in out}), "link": line, "kind": kind(c), "host": h, "port": p})
    return out


# ---------------- хранилище ----------------
class Store:
    def __init__(s):
        os.makedirs(DATA, exist_ok=True); os.chmod(DATA, 0o700)
        s.subs = jload("subs.json", []); s.srvs = jload("servers.json", [])
        s.set = {"mode": "sub", "tun": False, "socks": 10808, "http": 10809, "hwid": True, "line": "", "ua": "", "auto": False, "autoupd": True, "rules": {"proxy": "", "direct": "", "block": ""}, **jload("settings.json", {})}
        s.lock = threading.RLock()
        if not isinstance(s.set.get("route"), dict):       # 1.2.0: профили маршрутизации; mode и rules остаются для отката на 1.1.x
            s.set["route"] = rmigrate({**s.set, "sub": next((x["routing"] for x in s.subs if x.get("routing")), None)})

    def save(s):
        with s.lock: jsave("subs.json", s.subs); jsave("servers.json", s.srvs); jsave("settings.json", s.set)

    def hwid(s):
        f = P("hwid")
        try: return open(f).read().strip()
        except OSError: g = str(uuid.uuid4()).upper(); open(f, "w").write(g); os.chmod(f, 0o600); return g

    def sub(s, i): return next((x for x in s.subs if x["id"] == i), None)

    def add(s, text):
        text = text.strip()
        if LINK.match(text) or "\n" in text:
            m = s.sub(MANUAL)
            if not m: m = {"id": MANUAL, "name": "Мои серверы", "url": ""}; s.subs.append(m)
            n = 0
            # по строкам; в строке — новая ссылка только с новой схемы (в названии после # бывают пробелы)
            for line in (x.strip() for l in text.splitlines() for x in re.split(r"\s+(?=(?:vless|vmess|trojan|ss|hysteria2|hy2)://)", l.strip(), flags=re.I)):
                if not LINK.match(line): continue
                got = parse(MANUAL, line)
                for x in got: x["name"] = uniq(x["name"], {y["name"] for y in s.srvs if y["sub"] == MANUAL}); s.srvs.append(x); n += 1
            m["count"] = sum(1 for y in s.srvs if y["sub"] == MANUAL); m["updated"] = now(); s.save()
            return None if n else "в тексте нет ссылок серверов"
        if not re.match(r"^https?://", text, re.I): return "это не ссылка подписки и не ссылка сервера"
        old = next((x for x in s.subs if x.get("url") == text), None)
        if old: return s.update(old)
        sb = {"id": hashlib.sha256(text.encode()).hexdigest()[:10], "url": text, "name": urllib.parse.urlsplit(text).hostname or "Подписка"}
        s.subs.append(sb); e = s.update(sb)
        if e and not any(y["sub"] == sb["id"] for y in s.srvs): s.subs.remove(sb); s.save()
        return e

    def update(s, sb):
        if sb["id"] == MANUAL: return None
        q = urllib.request.Request(sb["url"], headers={"User-Agent": s.set.get("ua") or f"NiiiiiiConnect/{VER} ({OS_NAME})", "Accept-Encoding": "identity"})
        if s.set.get("hwid"):
            q.add_header("X-Hwid", s.hwid()); q.add_header("X-Device-OS", OS_NAME); q.add_header("X-Ver-OS", platform.release()); q.add_header("X-Device-Model", platform.node() and (OS_NAME + " PC"))
        try:
            with urllib.request.urlopen(q, timeout=25) as r: body = r.read().decode("utf-8", "replace"); h = r.headers
        except urllib.error.HTTPError as e: sb["error"] = f"сервер подписки ответил {e.code}"; s.save(); return sb["error"]
        except Exception as e: sb["error"] = str(getattr(e, "reason", e)); s.save(); return sb["error"]
        lst = parse(sb["id"], body)
        if not lst: sb["error"] = "в ответе нет серверов"; s.save(); return sb["error"]
        def hdr(k):
            v = (h.get(k) or "").strip()
            if v.startswith("base64:"):
                try: v = b64(v[7:]).decode()
                except ValueError: pass
            return v
        if hdr("profile-title"): sb["name"] = hdr("profile-title")
        if hdr("profile-update-interval").isdigit(): sb["hours"] = int(hdr("profile-update-interval"))     # 12.12
        if hdr("routing-geo-update-interval").isdigit(): sb["geoh"] = int(hdr("routing-geo-update-interval"))     # 1.2.0: как у INCY, часы
        ui = h.get("subscription-userinfo") or ""
        for k in ("upload", "download", "total", "expire"):
            m = re.search(k + r"\s*=\s*(\d+)", ui); sb[k] = int(m[1]) if m else 0
        if h.get("routing"):                     # 1.2.0: заголовок по INCY — ссылка incy://, happ://, ://routing/… или голый base64
            pr, e = rimport(h.get("routing"))
            if pr: sb["routing"] = pr
        sb["web"] = h.get("profile-web-page-url") or ""; sb["support"] = h.get("support-url") or ""
        sb["announce"] = hdr("announce")[:300]     # 12.12: уведомление кабинета (о тарифах); закрыли в кабинете — заголовка нет
        with s.lock: s.srvs = [x for x in s.srvs if x["sub"] != sb["id"]] + lst
        sb.update(count=len(lst), updated=now(), error=""); s.save(); return None

    def remove(s, i):
        with s.lock: s.subs = [x for x in s.subs if x["id"] != i]; s.srvs = [x for x in s.srvs if x["sub"] != i]
        s.save()


# ---------------- конфиг Xray ----------------
def rule(t, dom=None, ip=None):
    r = {"type": "field"}
    if dom: r["domain"] = list(dom)
    if ip: r["ip"] = list(ip)
    r["balancerTag" if t.startswith("b:") else "outboundTag"] = t[2:]
    return r


def catchall(r):
    return set(r) <= {"type", "network", "outboundTag", "balancerTag", "ruleTag"} and ("outboundTag" in r or "balancerTag" in r) \
        and r.get("network", "tcp,udp").replace(" ", "") in ("tcp,udp", "udp,tcp")


# ---------------- маршрутизация 1.2.0 ----------------
# Общая с Routing.java (Android) и Routing.cs (Windows): одинаковый вход даёт одинаковый ответ, сверяется примерами tests/routing/*.json.
# Профиль — в формате INCY/Happ (docs.incy.cc/en/routing), плюс наши поля id и RouteOrder. Без файлов и сети.
R_ORDER = "block-proxy-direct"
R_DS = ("AsIs", "IPIfNonMatch", "IPOnDemand")
R_LISTS = ("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp")
R_RU = ["geosite:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai"]
R_BLOCKED = {"Name": "Заблокированное", "GlobalProxy": "false", "ProxySites": ["geosite:ru-blocked"], "ProxyIp": ["geoip:ru-blocked"]}
R_MAX_LINES = 2000
R_IP4 = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$")
R_IP6 = re.compile(r"^[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}(/[0-9]{1,3})?$")
R_PFX = re.compile(r"^(geosite|domain|full|regexp|keyword|ext):.+$")
R_HOST = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$")


def rline(x):
    """строка списка -> ("dom"|"ip", значение), None — пустая или комментарий, ("bad", x) — не понята"""
    x = str(x).strip()
    if not x or x.startswith("#"): return None
    if x.startswith("geoip:"): return ("ip", x) if len(x) > 6 else ("bad", x)
    if R_PFX.match(x): return ("dom", x)
    if R_IP4.match(x) or R_IP6.match(x): return ("ip", x)
    h = re.sub(r"^[A-Za-z]+://", "", x)
    h = re.split(r"[/?#]", h, maxsplit=1)[0]
    h = re.sub(r":[0-9]+$", "", h).lower()
    if h.startswith("*."): h = h[2:]
    h = h.strip(".")
    if R_IP4.match(h): return ("ip", h)
    if any(ord(ch) > 127 for ch in h):
        try: h = ".".join(l.encode("idna").decode("ascii") if any(ord(ch) > 127 for ch in l) else l for l in h.split("."))
        except UnicodeError: return ("bad", x)
    return ("dom", "domain:" + h) if R_HOST.match(h) else ("bad", x)


def rsplit(lines):
    """список строк или текст -> (домены, адреса, номера непонятых строк с 1); не больше R_MAX_LINES значащих"""
    if isinstance(lines, str): lines = lines.split("\n")
    dom, ip, bad, n = [], [], [], 0
    for i, x in enumerate(lines or []):
        r = rline(x)
        if r is None: continue
        n += 1
        if n > R_MAX_LINES: break
        if r[0] == "bad": bad.append(i + 1)
        else:
            lst = dom if r[0] == "dom" else ip
            if r[1] not in lst: lst.append(r[1])
    return dom, ip, bad


def rstr(p, k, d=""):
    v = (p or {}).get(k)
    if isinstance(v, bool): return "true" if v else "false"
    return v.strip() if isinstance(v, str) and v.strip() else d


def risip(s): return bool(R_IP4.match(s) or R_IP6.match(s)) and "/" not in s


def rdoh(u): return u if u.lower().startswith("https://") else ""


def rdns(p, near=()):
    """DNS ядра из профиля: местный (DoU/DoH) для российских имён и сайта поставщика (near), остальное — через сервер"""
    loc = rdoh(rstr(p, "DomesticDNSDomain")) if rstr(p, "DomesticDNSType").lower() == "doh" else ""
    loc = loc or rstr(p, "DomesticDNSIP") or rstr(p, "DomesticDns") or "77.88.8.8"
    if rstr(p, "RemoteDNSType").lower() == "dou": rem = rstr(p, "RemoteDNSIP") or "1.1.1.1"
    else: rem = rdoh(rstr(p, "RemoteDNSDomain")) or rstr(p, "RemoteDns") or "https://1.1.1.1/dns-query"
    d = {"servers": [{"address": loc, "domains": list(R_RU) + list(near), "skipFallback": True}, rem], "queryStrategy": "UseIPv4"}
    h = (p or {}).get("DnsHosts")
    if isinstance(h, dict):
        h = {str(k): v for k, v in h.items() if isinstance(v, str) and v.strip()}
        if h: d["hosts"] = h
    return d


def rhost(u):
    m = re.match(r"^[A-Za-z0-9+.-]+://\[?([^/\]:?#]+)", u)
    return m.group(1).lower() if m and not risip(m.group(1)) else ""


def rdnsip(p, direct, proxy):
    """правила для самих DNS-серверов: местный напрямую, остальные через сервер"""
    d = rdns(p); loc = d["servers"][0]["address"]; rem = d["servers"][1]
    dip = ["77.88.8.8", "77.88.8.1"]
    if risip(loc) and loc not in dip: dip.insert(0, loc)
    pip = [x for x in ([rem] if risip(rem) else []) + ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"] if x not in dip]
    pip = list(dict.fromkeys(pip)); out = []
    if rhost(loc): out.append(rule(direct, dom=["full:" + rhost(loc)]))
    out.append(rule(direct, ip=dip))
    if rhost(rem): out.append(rule(proxy, dom=["full:" + rhost(rem)]))
    out.append(rule(proxy, ip=pip))
    return out


def rorder(p):
    o = rstr(p, "RouteOrder").lower()
    return o if sorted(o.split("-")) == ["block", "direct", "proxy"] else R_ORDER


def rds(p, d="IPIfNonMatch"):
    v = rstr(p, "DomainStrategy")
    return v if v in R_DS else d


def rpick(inp):
    """(вид, профиль): вид keep — правила JSON-сервера как есть, all — всё через сервер, prof — по профилю"""
    cur = (inp.get("cur") or "sub"); sub = inp.get("sub") if isinstance(inp.get("sub"), dict) else None
    if cur not in ("sub", "blocked", "all"):
        my = next((x for x in inp.get("my") or [] if isinstance(x, dict) and x.get("id") == cur), None)
        if my: return "prof", my, True
        cur = "sub"
    if cur == "all": return "all", sub, False
    if cur == "blocked": return "prof", ({**sub, "GlobalProxy": "false"} if sub else dict(R_BLOCKED)), False
    if inp.get("json"): return "keep", sub, False
    return ("prof", sub, False) if sub else ("all", None, False)


def route(inp):
    """вход: cur, my, sub (профиль подписки), json (сервер со своими правилами), json_rules (без inboundTag), json_ds, own {block,direct,proxy},
    ends (адреса входов), near (имена сайта поставщика, см. near()), tags {proxy: "o:x"|"b:x", direct, block, dns}, mid и apps (правила платформы).
    Ответ: rules, dns (None — оставить DNS сервера), domainStrategy"""
    tg = inp.get("tags") or {}; proxy = tg.get("proxy") or "o:proxy"
    direct, block, dnsout = "o:" + (tg.get("direct") or "direct"), "o:" + (tg.get("block") or "block"), tg.get("dns") or "dns-out"
    kind, p, mine = rpick(inp)
    jr = [r for r in inp.get("json_rules") or [] if isinstance(r, dict)] if inp.get("json") else []
    out = []
    eh = list(dict.fromkeys(str(h).strip().strip("[]") for h in inp.get("ends") or [] if str(h).strip().strip("[]")))
    eip = [h for h in eh if R_IP4.match(h) or ":" in h]; edom = ["full:" + h.lower() for h in eh if h not in eip]
    nr = list(dict.fromkeys("full:" + h.lower() for h in inp.get("near") or [] if isinstance(h, str) and h))     # 1.3.4: сайт поставщика — напрямую в любом режиме: нужен, когда сервер не отвечает
    edom = list(dict.fromkeys(edom + nr))
    if edom: out.append(rule(direct, dom=edom))
    if eip: out.append(rule(direct, ip=eip))
    out += [r for r in inp.get("mid") or [] if isinstance(r, dict)]
    own = inp.get("own") or {}
    for k, t in (("block", block), ("direct", direct), ("proxy", proxy)):
        dom, ip, _ = rsplit(str(own.get(k) or ""))
        if dom: out.append(rule(t, dom=dom))
        if ip: out.append(rule(t, ip=ip))
    out += [r for r in inp.get("apps") or [] if isinstance(r, dict)]
    if kind == "keep":
        out += jr
        return {"rules": out, "dns": None, "domainStrategy": inp.get("json_ds") if inp.get("json_ds") in R_DS else rds(p)}
    out += [r for r in jr if r.get("outboundTag") == dnsout]
    out += rdnsip(p, direct, proxy)
    if kind == "all": out += [rule(direct, ip=["geoip:private"]), {**rule(proxy), "network": "tcp,udp"}]
    else:
        for w in rorder(p).split("-"):
            t, k = (block, "Block") if w == "block" else (proxy, "Proxy") if w == "proxy" else (direct, "Direct")
            a, b = p.get(k + "Sites"), p.get(k + "Ip")
            dom, ip, _ = rsplit((a if isinstance(a, list) else []) + (b if isinstance(b, list) else []))
            if dom: out.append(rule(t, dom=dom))
            if ip: out.append(rule(t, ip=ip))
        out += [rule(direct, ip=["geoip:private"]), {**rule(proxy if rstr(p, "GlobalProxy", "true").lower() == "true" else direct), "network": "tcp,udp"}]
    jds = inp.get("json_ds") if inp.get("json") and not mine and inp.get("json_ds") in R_DS else None
    return {"rules": out, "dns": None if inp.get("json") and not mine else rdns(p, nr), "domainStrategy": jds or rds(p)}


def rmigrate(s):
    """настройки 1.1.x -> route {cur, my}: mode sub/split/global; на Windows ещё ds, dnsRemote, dnsLocal («Расширенные»)"""
    cur = {"split": "blocked", "global": "all"}.get(s.get("mode"), "sub")
    ds = str(s.get("ds") or ""); rem = str(s.get("dnsRemote") or "").strip(); loc = str(s.get("dnsLocal") or "").strip()
    if ds not in R_DS and not rem and not loc: return {"cur": cur, "my": []}
    sub = s.get("sub") if isinstance(s.get("sub"), dict) else None
    if cur == "all": p = {"GlobalProxy": "true"}
    else: p = json.loads(json.dumps(sub)) if sub else dict(R_BLOCKED)
    if cur == "blocked": p["GlobalProxy"] = "false"
    p.update(id="mine", Name="Мои настройки")
    if ds in R_DS: p["DomainStrategy"] = ds
    if rem: p.update({"RemoteDNSType": "DoH", "RemoteDNSDomain": rem} if rdoh(rem) else {"RemoteDNSType": "DoU", "RemoteDNSIP": rem})
    if loc: p.update({"DomesticDNSType": "DoH", "DomesticDNSDomain": loc} if rdoh(loc) else {"DomesticDNSType": "DoU", "DomesticDNSIP": loc})
    return {"cur": "mine", "my": [p]}


R_STR = ("Name", "GlobalProxy", "RemoteDNSType", "RemoteDNSDomain", "RemoteDNSIP", "DomesticDNSType", "DomesticDNSDomain", "DomesticDNSIP",
         "RemoteDns", "DomesticDns", "Geoipurl", "Geositeurl", "LastUpdated", "DomainStrategy", "FakeDNS", "RouteOrder", "UseChunkFiles")


def rimport(text):
    """ссылка incy://routing/add|onadd/…, happ://…, ://routing/…, base64 или JSON -> (профиль, None) | (None, "off"|"bad"|"big")"""
    t = str(text or "").strip()
    if len(t) > 65536: return None, "big"
    m = re.match(r"^(?:[A-Za-z]*:)?//routing/(add|onadd|off)/?(.*)$", t, re.S)
    if m:
        if m.group(1) == "off": return None, "off"
        t = m.group(2).strip()
    if not t.startswith("{"):
        try: t = b64(t).decode("utf-8")
        except (ValueError, UnicodeDecodeError): return None, "bad"
    try: p = json.loads(t)
    except ValueError: return None, "bad"
    if not isinstance(p, dict): return None, "bad"
    n = 0
    for k in R_LISTS:
        v = p.get(k)
        if v is None: continue
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v): return None, "bad"
        n += len(v)
    if n > 5000: return None, "big"
    for k in R_STR:
        if k in p and isinstance(p[k], bool): p[k] = "true" if p[k] else "false"
        if k in p and not isinstance(p[k], str): return None, "bad"
    if "DnsHosts" in p and not (isinstance(p["DnsHosts"], dict) and all(isinstance(v, str) for v in p["DnsHosts"].values())): return None, "bad"
    for k in ("Geoipurl", "Geositeurl"):
        if k in p and not rdoh(p[k]): p[k] = ""
    if "DomainStrategy" in p and p["DomainStrategy"] not in R_DS: del p["DomainStrategy"]
    if "RouteOrder" in p and rorder(p) != p["RouteOrder"].lower(): del p["RouteOrder"]
    p.pop("id", None)
    p["Name"] = (rstr(p, "Name") or "Профиль")[:40]
    return p, None


def rexport(p):
    q = {k: v for k, v in p.items() if k != "id"}
    return "incy://routing/add/" + base64.b64encode(json.dumps(q, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")


RERR = {"off": "это ссылка «выключить маршрутизацию», а не профиль", "bad": "не похоже на профиль маршрутизации", "big": "профиль слишком большой"}


def rcheck(r):
    """route с экрана -> (route, None) | (None, текст ошибки): свои профили проверяются как при импорте, не больше 20"""
    my = r.get("my") if isinstance(r.get("my"), list) else []
    if len(my) > 20: return None, "не больше 20 своих профилей"
    out = []
    for x in my:
        if not isinstance(x, dict) or not re.fullmatch(r"[A-Za-z0-9_-]{1,16}", str(x.get("id") or "")) or x["id"] in ("sub", "blocked", "all"): return None, "профиль без номера"
        pr, e = rimport(json.dumps(x, ensure_ascii=False))
        if e: return None, f"«{x.get('Name') or x['id']}»: {RERR.get(e, e)}"
        pr["id"] = x["id"]; out.append(pr)
    cur = str(r.get("cur") or "sub")
    if cur not in ("sub", "blocked", "all") and not any(x["id"] == cur for x in out): cur = "sub"
    return {"cur": cur, "my": out}, None


# вырезание из журнала для «Скопировать» и «Поделиться»: порядок важен, тот же в Routing.java и Routing.cs
R_MASK = [
    (re.compile(r"(?i)(?:vless|vmess|trojan|ssr?|hy2|hysteria2?|tuic|wireguard|wg|incy|happ|https?|sub)://[^ \t\r\n\"'<>]+"), "[ссылка]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"), "[почта]"),
    (re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"), "[ключ]"),
    (re.compile(r"(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![0-9A-Za-z:])|(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?(?![0-9A-Za-z:])"), "[адрес]"),
    (re.compile(r"(?<![0-9.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9.])"), "[адрес]"),
    (re.compile(r"(?<![A-Za-z0-9_+=-])(?=[A-Za-z0-9_+=-]*[0-9])(?=[A-Za-z0-9_+=-]*[A-Za-z])[A-Za-z0-9_+=-]{16,}(?![A-Za-z0-9_+=-])"), "[ключ]"),
]
R_KEEP = ("127.0.0.1", "0.0.0.0", "::1", "::")


def rmask(text, hosts=()):
    """ссылки, почта, ключи, адреса и имена наших серверов -> [метки]"""
    s = str(text)
    for h in sorted({str(h).strip().strip("[]").lower() for h in hosts if len(str(h).strip().strip("[]")) > 3 and not risip(str(h).strip().strip("[]"))}, key=lambda x: (-len(x), x)):
        s = re.sub(re.escape(h), "[сервер]", s, flags=re.I)
    for rx, rep in R_MASK:
        s = rx.sub(lambda m: m.group(0) if m.group(0) in R_KEEP else rep, s)
    return s


def near(subs):
    """1.3.4: имена сайта поставщика: full:<имя> из DirectSites профиля подписки, равные узлу её ссылки или его родителю. Чужие имена профиль сюда не добавит"""
    r = []
    for x in subs:
        try: h = (urllib.parse.urlsplit(x.get("url") or "").hostname or "").lower()
        except ValueError: continue
        ds = (x.get("routing") or {}).get("DirectSites")
        for s in ds if h and isinstance(ds, list) else []:
            n = s[5:].lower() if isinstance(s, str) and s.startswith("full:") else ""
            if "." in n and ("." + h).endswith("." + n): r.append(n)
    return list(dict.fromkeys(r))


def build(st, sv):
    sb = st.sub(sv["sub"]) or {}; prof = sb.get("routing") or next((x["routing"] for x in st.subs if x.get("routing")), None)
    rs = st.set.get("route") or {"cur": "sub", "my": []}; rules = []
    if sv.get("json"):
        c = json.loads(json.dumps(sv["json"])); c.pop("meta", None); c.pop("remarks", None)
        rt = c.setdefault("routing", {}); rules = [r for r in rt.get("rules", []) if "inboundTag" not in r]
        last = next((r for r in reversed(rules) if catchall(r)), None)
        first = next((o.get("tag", "proxy") for o in c["outbounds"] if o.get("protocol") not in ("freedom", "blackhole", "dns")), "proxy")
        proxy = ("b:" + last["balancerTag"] if "balancerTag" in last else "o:" + last["outboundTag"]) if last else "o:" + first
    else:
        ob, _ = outbound(sv["link"]); ob["tag"] = "proxy"
        c = {"outbounds": [ob], "routing": {}}; proxy = "o:proxy"
    outs = c["outbounds"]
    tag = lambda proto, d: next((o.get("tag") or d for o in outs if o.get("protocol") == proto), d)
    direct, block = tag("freedom", "direct"), tag("blackhole", "block")
    if not any(o.get("tag") == direct for o in outs): outs.append({"tag": direct, "protocol": "freedom"})
    if not any(o.get("tag") == block for o in outs): outs.append({"tag": block, "protocol": "blackhole"})
    if not any(o.get("protocol") == "dns" for o in outs): outs.append({"tag": "dns-out", "protocol": "dns"})
    dnsout = next(o["tag"] for o in outs if o.get("protocol") == "dns")
    rt = c["routing"]
    # 1.2.0: правила собирает route() — одинаково с Android и Windows (tests/routing/cases.json)
    r = route({"cur": rs.get("cur"), "my": rs.get("my"), "sub": prof, "json": bool(sv.get("json")), "json_rules": rules, "json_ds": rt.get("domainStrategy") or "",
               "own": st.set.get("rules") or {}, "ends": [h for x in st.srvs for h, _ in ends(x)], "near": near(st.subs),
               "tags": {"proxy": proxy, "direct": direct, "block": block, "dns": dnsout}})
    rt["rules"] = [{"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}] + r["rules"]
    rt["domainStrategy"] = r["domainStrategy"]
    if r["dns"] is not None: c["dns"] = r["dns"]
    # счётчики трафика для скорости на главном экране: xray api statsquery
    c["api"] = {"tag": "api", "services": ["StatsService"]}; c["stats"] = {}
    c["policy"] = {"system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}}
    sn = {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}
    c["inbounds"] = [{"tag": "api-in", "protocol": "dokodemo-door", "listen": "127.0.0.1", "port": st.set.get("api") or 10085, "settings": {"address": "127.0.0.1"}},
                     {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": st.set["socks"], "settings": {"udp": True, "auth": "noauth"}, "sniffing": sn},
                     {"tag": "http-in", "protocol": "http", "listen": "127.0.0.1", "port": st.set["http"], "settings": {}, "sniffing": sn}]
    if st.set.get("tun"):
        c["inbounds"].append({"tag": "tun-in", "protocol": "tun", "sniffing": sn, "settings": {
            "name": "utun9" if MAC else "niiiiii", "mtu": 1500, "gateway": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], "dns": ["1.1.1.1"],
            "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"], "autoOutboundsInterface": "auto"}})
        rt["rules"].insert(0, {"type": "field", "inboundTag": ["tun-in"], "port": "53", "outboundTag": dnsout})
    c["log"] = {"loglevel": "debug" if logv_on() else "warning", "error": P("xray.log"), "access": P("access.log") if logv_on() else "none"}
    return c


# ---------------- базы профиля и подробный журнал (1.2.0) ----------------
GEO_MAX = 30 * 1024 * 1024


def cur_prof(st, sv=None):
    """профиль, по которому идут правила выбранного сервера: из него берутся адреса баз"""
    sv = sv or next((x for x in st.srvs if srvkey(x) == st.set.get("line")), None) or (st.srvs[0] if st.srvs else None)
    sb = (st.sub(sv["sub"]) if sv else None) or {}; prof = sb.get("routing") or next((x["routing"] for x in st.subs if x.get("routing")), None)
    rs = st.set.get("route") or {}
    return rpick({"cur": rs.get("cur"), "my": rs.get("my"), "sub": prof, "json": bool(sv and sv.get("json"))})[1]


def geo_dir(p):
    gi, gs = rdoh(rstr(p, "Geoipurl")), rdoh(rstr(p, "Geositeurl"))
    return (P("geo", hashlib.sha256((gi + "\n" + gs).encode()).hexdigest()[:8]), gi, gs) if gi and gs else (None, "", "")


def asset_dir(xr, p):
    d = geo_dir(p)[0]
    if d and all(os.path.exists(os.path.join(d, f)) for f in ("geoip.dat", "geosite.dat")): return d
    return os.path.dirname(xr) if os.path.exists(os.path.join(os.path.dirname(xr), "geoip.dat")) else P("bin")


def geo_fetch(p, force=False):
    """скачать базы профиля, если их нет или они старше интервала (routing-geo-update-interval подписки, иначе 72 ч);
    None — ничего не делали или успех. Скачивается рядом и подменяется, при ошибке остаются прежние"""
    d, gi, gs = geo_dir(p)
    if not d: return None
    hours = next((x.get("geoh") for x in ST.subs if x.get("routing") == p and 0 < (x.get("geoh") or 0) <= 8760), 72)
    os.makedirs(d, exist_ok=True)
    pr = urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{ST.set['http']}"} if CORE.on and not ST.set.get("tun") else {})
    got = False
    for u, n in ((gi, "geoip.dat"), (gs, "geosite.dat")):
        f = os.path.join(d, n)
        if not force and os.path.exists(f) and time.time() - os.path.getmtime(f) < hours * 3600: continue
        try:
            q = urllib.request.Request(u, headers={"User-Agent": f"NiiiiiiConnect/{VER}"})
            with urllib.request.build_opener(pr).open(q, timeout=180) as r: data = r.read(GEO_MAX + 1)
            if len(data) < 1000 or len(data) > GEO_MAX: return f"база {n}: неверный размер"
            with open(f + ".new", "wb") as o: o.write(data)
            os.replace(f + ".new", f); got = True
        except Exception as e: return f"база {n}: {getattr(e, 'reason', e)}"
    if got: log("базы списков обновлены")
    return None


def logv_on(): return (ST.set.get("logv") or 0) > now()


def logv_set(on):
    """«Подробно на час»: уровень ядра debug и журнал соединений; ядро перезапускается (перерыв около секунды)"""
    ST.set["logv"] = now() + 3600e3 if on else 0; ST.save()
    log("подробный журнал " + ("включён на час" if on else "выключен"), lv="w")
    return CORE.reconnect() if CORE.on else None


def logv_loop():
    while True:
        time.sleep(30)
        try:
            if ST.set.get("logv") and not logv_on(): logv_set(False)
        except Exception as e: log("подробный журнал:", e, lv="e")


XLV = {"Error": "e", "Warning": "w", "Info": "i", "Debug": "d"}


def log_items():
    """записи программы и ядра (xray.log, access.log) по времени"""
    out = list(LOGM)
    for name in ("xray.log", "access.log"):
        for l in tail(name, 128 * 1024).splitlines()[-400:]:
            m = re.match(r"^(\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)(?:\.\d+)? (?:\[(\w+)\] )?(.*)$", l)
            if not m: continue
            ts = time.mktime(tuple(int(x) for x in m.groups()[:6]) + (0, 0, -1)) * 1000
            out.append({"t": int(ts), "lv": XLV.get(m[7], "i"), "src": "core", "m": m[8]})
    out.sort(key=lambda x: x["t"]); return out[-800:]


LVN = {"e": 0, "w": 1, "i": 2, "d": 3}


def log_pick(lv="i", q=""):
    q = str(q or "").lower(); lim = LVN.get(lv, 2)
    return [x for x in log_items() if LVN.get(x["lv"], 2) <= lim and (not q or q in x["m"].lower())]


def log_text(items):
    lvt = {"e": "ошибка", "w": "важное", "i": "инфо", "d": "отладка"}
    return "\n".join(time.strftime("%d.%m %H:%M:%S", time.localtime(x["t"] / 1000)) + f"  {lvt.get(x['lv'], 'инфо')}  {'ядро' if x['src'] == 'core' else 'программа'}  " + x["m"] for x in items)


def mask_hosts():
    hs = {h for x in ST.srvs for h, _ in ends(x)}
    hs |= {urllib.parse.urlsplit(x.get("url") or "").hostname or "" for x in ST.subs}
    return [h for h in hs if h]


def log_save(text):
    """«Поделиться» на ПК: файл в «Загрузках» и открыть папку"""
    d = os.path.join(HOME, "Downloads")
    if not os.path.isdir(d): d = HOME
    f = os.path.join(d, time.strftime("niiiiii-log-%Y%m%d-%H%M.txt"))
    with open(f, "w", encoding="utf-8") as o: o.write(text + "\n")
    try: subprocess.Popen(["open" if MAC else "xdg-open", d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError: pass
    return f


# ---------------- прокси системы ----------------
def run(*a, t=10):
    try: return subprocess.run(a, capture_output=True, text=True, timeout=t)
    except (OSError, subprocess.SubprocessError): return None


class SysProxy:
    """Linux: GNOME (gsettings) и KDE (kwriteconfig); macOS: networksetup для каждой включённой службы. Прежние значения — в state.json"""
    @staticmethod
    def services():
        r = run("networksetup", "-listallnetworkservices")
        return [l for l in (r.stdout.splitlines()[1:] if r and r.returncode == 0 else []) if l and not l.startswith("*")]

    @staticmethod
    def read():
        if MAC:
            o = {}
            for s in SysProxy.services():
                o[s] = {k: (run("networksetup", f"-get{k}", s).stdout if run("networksetup", f"-get{k}", s) else "") for k in ("webproxy", "securewebproxy", "socksfirewallproxy")}
            return {"mac": o}
        o = {}
        if shutil.which("gsettings"):
            g = lambda *k: (run("gsettings", "get", *k).stdout or "").strip() if run("gsettings", "get", *k) else ""
            o["gnome"] = {"mode": g("org.gnome.system.proxy", "mode"), "http": [g("org.gnome.system.proxy.http", "host"), g("org.gnome.system.proxy.http", "port")],
                          "https": [g("org.gnome.system.proxy.https", "host"), g("org.gnome.system.proxy.https", "port")],
                          "socks": [g("org.gnome.system.proxy.socks", "host"), g("org.gnome.system.proxy.socks", "port")], "ignore": g("org.gnome.system.proxy", "ignore-hosts")}
        kw = shutil.which("kreadconfig6") or shutil.which("kreadconfig5")
        if kw:
            k = lambda key: (run(kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key).stdout or "").strip()
            o["kde"] = {key: k(key) for key in ("ProxyType", "httpProxy", "httpsProxy", "socksProxy", "NoProxyFor")}
        return o

    @staticmethod
    def set(http, socks):
        if MAC:
            for s in SysProxy.services():
                run("networksetup", "-setwebproxy", s, "127.0.0.1", str(http)); run("networksetup", "-setsecurewebproxy", s, "127.0.0.1", str(http))
                run("networksetup", "-setsocksfirewallproxy", s, "127.0.0.1", str(socks)); run("networksetup", "-setproxybypassdomains", s, "localhost", "127.0.0.1", "*.local", "169.254/16")
            return
        if shutil.which("gsettings"):
            for k, p in (("http", http), ("https", http), ("socks", socks)):
                run("gsettings", "set", f"org.gnome.system.proxy.{k}", "host", "127.0.0.1"); run("gsettings", "set", f"org.gnome.system.proxy.{k}", "port", str(p))
            run("gsettings", "set", "org.gnome.system.proxy", "ignore-hosts", "['localhost', '127.0.0.0/8', '::1']")
            run("gsettings", "set", "org.gnome.system.proxy", "mode", "manual")
        kw = shutil.which("kwriteconfig6") or shutil.which("kwriteconfig5")
        if kw:
            for key, v in (("ProxyType", "1"), ("httpProxy", f"http://127.0.0.1 {http}"), ("httpsProxy", f"http://127.0.0.1 {http}"), ("socksProxy", f"socks://127.0.0.1 {socks}"), ("NoProxyFor", "localhost,127.0.0.1")):
                run(kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, v)
            run("dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:")

    @staticmethod
    def restore(prev):
        prev = prev or {}
        if MAC:
            for s, v in (prev.get("mac") or {}).items():
                for k, flag in (("webproxy", "-setwebproxystate"), ("securewebproxy", "-setsecurewebproxystate"), ("socksfirewallproxy", "-setsocksfirewallproxystate")):
                    on = "Enabled: Yes" in (v.get(k) or "")
                    m = re.search(r"Server: (\S*)\s+Port: (\d+)", v.get(k) or "")
                    if on and m: run("networksetup", "-set" + k, s, m[1], m[2])
                    run("networksetup", flag, s, "on" if on else "off")
            return
        g = prev.get("gnome")
        if g and shutil.which("gsettings"):
            for k in ("http", "https", "socks"):
                h, p = g.get(k, ["''", "0"])
                run("gsettings", "set", f"org.gnome.system.proxy.{k}", "host", h.strip("'") or ""); run("gsettings", "set", f"org.gnome.system.proxy.{k}", "port", p or "0")
            if g.get("ignore"): run("gsettings", "set", "org.gnome.system.proxy", "ignore-hosts", g["ignore"])
            run("gsettings", "set", "org.gnome.system.proxy", "mode", (g.get("mode") or "'none'").strip("'"))
        k = prev.get("kde"); kw = shutil.which("kwriteconfig6") or shutil.which("kwriteconfig5")
        if k and kw:
            for key, v in k.items(): run(kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, v or ("0" if key == "ProxyType" else ""))
            run("dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:")


# ---------------- ядро ----------------
def xray_path():
    for p in (P("bin", "xray"), os.path.join(APPDIR, "xray"), shutil.which("xray") or ""):
        if p and os.path.isfile(p) and os.access(p, os.X_OK): return p
    return None


class Core:
    def __init__(s, st):
        s.st, s.proc, s.on, s.since, s.err, s.lock = st, None, False, 0, "", threading.RLock()
        s.root = False                    # ядро запущено через pkexec: останавливать так же, даже если TUN уже выключили в настройках

    def connect(s, key=None):
        with s.lock:
            st = s.st; key = key or st.set.get("line")
            sv = next((x for x in st.srvs if srvkey(x) == key), None) or (st.srvs[0] if st.srvs else None)
            if not sv: return "нет серверов: добавьте подписку"
            xr = xray_path()
            if not xr: return "не найдено ядро Xray: запустите установку заново"
            st.set["line"] = srvkey(sv); st.set["api"] = free_port(); st.save()
            cfg = build(st, sv); f = P("run.json"); jsave("run.json", cfg)
            env = dict(os.environ, XRAY_LOCATION_ASSET=asset_dir(xr, cur_prof(st, sv)))
            t = run(xr, "run", "-test", "-config", f, t=20)
            if not t or t.returncode != 0: return "конфиг не принят: " + ((t.stdout + t.stderr)[-300:] if t else "ядро не запустилось")
            s._stop(); rotate("xray.log"); rotate("access.log"); s.root = False
            if st.set.get("tun"):
                cmd = [xr, "run", "-config", f]
                if os.geteuid() != 0:
                    if MAC: return s._mac_tun(xr, f, env) and s._off("без прав администратора TUN не включить")
                    if not shutil.which("pkexec"): return s._off("для TUN нужен pkexec (polkit) или запуск от root")
                    cmd = ["pkexec", "env", "XRAY_LOCATION_ASSET=" + env["XRAY_LOCATION_ASSET"]] + cmd; s.root = True
                s.proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            else:
                s.proc = subprocess.Popen([xr, "run", "-config", f], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            for _ in range(480 if s.root else 60):              # pkexec ждёт пароль человека
                if s.proc.poll() is not None: return s._off("ядро остановилось, см. " + P("xray.log"))
                if tcp_ms("127.0.0.1", st.set["http"], 0.3) is not None: break
                time.sleep(0.25)
            else: return s._off("ядро не ответило за 15 секунд, см. " + P("xray.log"))      # 21.12: раньше считалось подключённым
            if not st.set.get("tun"):
                state = jload("state.json", {})
                if "proxy" not in state: state["proxy"] = SysProxy.read()
                state["pid"] = s.proc.pid; jsave("state.json", state); SysProxy.set(st.set["http"], st.set["socks"])
            s.on, s.since, s.err = True, time.time(), ""; s.total, s.last = 0, None; s.skip = {o.get("tag") for o in cfg["outbounds"] if o.get("protocol") in ("freedom", "blackhole", "dns")} | {"api"}; log("включено:", sv["name"], "TUN" if st.set.get("tun") else "прокси")
            return None

    def _mac_tun(s, xr, f, env):
        # macOS: ядро от root через стандартное окно пароля; pid в файле, чтобы потом остановить
        pidf = P("tun.pid"); asset = env["XRAY_LOCATION_ASSET"]
        sh = f"XRAY_LOCATION_ASSET={q(asset)} nohup {q(xr)} run -config {q(f)} >/dev/null 2>&1 & echo $! > {q(pidf)}"
        r = run("osascript", "-e", f'do shell script "{asq(sh)}" with administrator privileges', t=120)
        if not r or r.returncode != 0: return "без прав администратора TUN не включить"
        time.sleep(1.5); s.proc = None; s.on, s.since = True, time.time(); s.total, s.last = 0, None; log("включено: TUN (macOS)"); return None

    def _stop(s):
        if s.proc and s.proc.poll() is None:
            try:
                if s.root: run("pkexec", "kill", str(s.proc.pid))
                else: s.proc.terminate()
                s.proc.wait(5)
            except Exception:
                try: s.proc.kill()
                except Exception: pass
        if MAC and os.path.exists(P("tun.pid")):
            pid = open(P("tun.pid")).read().strip()
            if pid.isdigit(): run("osascript", "-e", f'do shell script "kill {pid}" with administrator privileges', t=60)
            os.remove(P("tun.pid"))
        s.proc = None

    def stats(s):
        """скорость (байт/с) и трафик за сеанс через сервер: счётчики ядра со сбросом"""
        if not s.on: return None
        xr = xray_path(); r = run(xr, "api", "statsquery", f"--server=127.0.0.1:{s.st.set.get('api')}", "-reset", t=3) if xr else None
        if not r or r.returncode != 0: return None
        try: st = json.loads(r.stdout or "{}").get("stat") or []
        except ValueError: return None
        up = dn = 0
        for x in st:
            n = (x.get("name") or "").split(">>>")
            if len(n) == 4 and n[0] == "outbound" and n[1] not in getattr(s, "skip", set()):
                v = int(x.get("value") or 0)
                if n[3] == "uplink": up += v
                else: dn += v
        t = time.time(); dt = max(0.2, t - s.last) if s.last else 1.0; s.last = t; s.total += up + dn
        return {"down": dn / dt, "up": up / dt, "total": s.total}

    def disconnect(s):
        with s.lock: s._off(); log("отключено")

    def _off(s, err=None):
        """остановить ядро и вернуть прокси системы -> err: после неудачного запуска компьютер не должен остаться с прокси на мёртвый порт"""
        s._stop(); state = jload("state.json", {})
        if "proxy" in state: SysProxy.restore(state["proxy"])
        try: os.remove(P("state.json"))
        except OSError: pass
        s.on = False
        if err: log("не включилось:", err, lv="e")
        return err

    def reconnect(s):
        with s.lock: s.disconnect(); return s.connect()


def q(s): return "'" + s.replace("'", "'\\''") + "'"
def asq(s): return s.replace("\\", "\\\\").replace('"', '\\"')        # строка внутри кавычек AppleScript


def srvkey(x): return x["sub"] + "|" + x["name"]


def free_port():
    with socket.socket() as k: k.bind(("127.0.0.1", 0)); return k.getsockname()[1]


def ours(url):
    """подписка Niiiiii VPS: сравниваем домен по отпечатку, чтобы в открытом коде не было адреса (как OurSub на Windows)"""
    try:
        h = (urllib.parse.urlsplit(url).hostname or "").lower().split(".")
        return len(h) >= 2 and hashlib.sha256((h[-2] + "." + h[-1]).encode()).hexdigest().startswith("3fe80bf3d96f5372")
    except ValueError: return False


def tcp_ms(host, prt, t=3.0):
    try:
        a = time.perf_counter()
        with socket.create_connection((host, prt), t): return int((time.perf_counter() - a) * 1000)
    except OSError: return None


def recover():
    """программа упала, пока была включена: вернуть прокси системы"""
    state = jload("state.json", {})
    if state.get("proxy") is not None:
        try:
            if state.get("pid"): os.kill(state["pid"], 0); return       # ядро прошлого запуска ещё живо — его остановит «Отключить»
        except OSError: pass
        SysProxy.restore(state["proxy"]); os.remove(P("state.json")); log("восстановлены настройки прокси после сбоя")


# ---------------- окно (страница) ----------------
TOKEN = os.environ.pop("NC_TOKEN", "") or secrets.token_urlsafe(16)   # после обновления окно остаётся с тем же адресом


# ---------- автообновление (11.12, 1.1.10) ----------
# Установленная программа (install.sh кладёт её в …/app рядом с …/bin) раз в 6 часов смотрит последний выпуск на GitHub,
# скачивает архив, сверяет SHA-256 по списку сумм выпуска и заменяет свои файлы; новая версия начинает работать
# после «Перезапустить» в окне или при следующем запуске. Запущенная из распакованной папки — только сообщает о версии.
REPO = "Niiiiiiku/niiiiii-connect"; UPD = {}; UPD_DATA = None      # 13.12: проверенный архив ждёт «Да» владельца


def vtuple(v): return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def installed(): return os.path.basename(APPDIR) == "app" and os.path.isdir(os.path.join(os.path.dirname(APPDIR), "bin"))


SIGN_N = int("86E85FAC01A6CDFEBABB21BD16E25C4FCC419FE9DFC025583C6DA22766981901AE04FD0F44496049D6100CE1861002ED4BA6F3E4EC0B91748EB4949E3510028258DC17121739252DCDE8EB074B272772A7216BECC2DAEBEF925F98652AC8D1ECA867D1F6E4B091FE90E3FE74980767E008E01A46CEE55446A9D16157BBF32AF34D7E7268A0D2089D98A4F7753ED461549CBFF738B903798594ADFEEDC4E4A0BDA8CE5B0FE41729944A2AA76AB0773335D48B07CAB7B9673056BB569148CD71D8A443412728C1C011FF31DD50F616580D046873848CAABF553DCDC1E1A4245C5BAD9C7D666FD032917B33ABDAD3926682A7C8E7F0282F25F50F91AE5BBD7266997A3C1AE91FF0303ABA70729EFE6B6B9DB00BC0E2CEEE15C2915742EDBD9B6C7BEEB983DB5157908874177A2632DEC6C83E43A35647D948922039E517B17B342A97BE19D2E5774DCB612A3443E4B4B951335F6DAADD2663A55322CA5DB1441E16F91E4302EBEBF58D03FCFAE4925C5104F1D70BC843351380E40CC328FB6D091F", 16)      # открытый ключ подписи выпусков (apps/publish/release-sign.pub), RSA-3072, e=65537


def sign_ok(data, sig):
    """RSA PKCS#1 v1.5 + SHA-256, только стандартная библиотека: подпись списка сумм ключом владельца"""
    k = (SIGN_N.bit_length() + 7) // 8
    if len(sig) != k: return False
    em = pow(int.from_bytes(sig, "big"), 65537, SIGN_N).to_bytes(k, "big")
    di = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(data).digest()
    return em == b"\x00\x01" + b"\xff" * (k - 3 - len(di)) + b"\x00" + di


def latest():
    """12.12: последняя версия. Сначала страница выпуска (переадресация на …/tag/vX): у неё нет предела API GitHub в 60 запросов
    в час с адреса, а мобильные операторы и общие сети его упирают. API — запасной путь"""
    try:
        q = urllib.request.Request(f"https://github.com/{REPO}/releases/latest", method="HEAD", headers={"User-Agent": "NiiiiiiConnect"})
        with urllib.request.urlopen(q, timeout=30) as r: m = re.search(r"/tag/v?(\d+\.\d+\.\d+)", r.geturl())
        if m: return m[1]
    except Exception: pass
    q = urllib.request.Request(f"https://api.github.com/repos/{REPO}/releases/latest", headers={"User-Agent": "NiiiiiiConnect"})
    with urllib.request.urlopen(q, timeout=30) as r: m = re.search(r'"tag_name"\s*:\s*"v?(\d+\.\d+\.\d+)"', r.read().decode())
    if not m: raise ValueError("GitHub не назвал версию")
    return m[1]


def upd_check(force=False):
    """force — кнопка «Проверить»: и при выключенном автообновлении; возвращает текст ошибки или None"""
    global UPD, UPD_DATA
    if not force and not ST.set.get("autoupd", True) or UPD.get("ready") or UPD.get("got"): return None
    try:
        def get(u):
            q = urllib.request.Request(u, headers={"User-Agent": "NiiiiiiConnect"})
            with urllib.request.urlopen(q, timeout=60) as r: return r.read()
        v = latest()
        if vtuple(v) <= vtuple(VER): UPD = {}; return None
        if not installed(): UPD = {"ver": v, "ready": False}; log("есть версия", v); return
        name = f"NiiiiiiConnect-{v}-linux-macos.tar.gz"; base = f"https://github.com/{REPO}/releases/download/v{v}/"
        sums = get(base + "SHA256SUMS.txt")
        if not sign_ok(sums, get(base + "SHA256SUMS.txt.sig")): raise ValueError("подпись выпуска не совпала")     # 11.12, аудит 7.14
        want = re.search(r"([0-9a-f]{64})\s+\*?" + re.escape(name), sums.decode())
        if not want: raise ValueError("в выпуске нет контрольной суммы")
        data = get(base + name)
        if hashlib.sha256(data).hexdigest() != want[1]: raise ValueError("контрольная сумма не совпала")
        # 13.12 (владелец: «после проверки должны быть уведомления об установке да/нет»): не ставим сами — ждём «Установить»
        UPD_DATA = data; UPD = {"ver": v, "ready": False, "got": True}; log("обновление", v, "скачано и проверено, спрашиваю, ставить ли")
    except Exception as e: log("проверка обновлений:", getattr(e, "reason", e)); return str(getattr(e, "reason", e))
    return None


def upd_install():
    """13.12: «Установить» в запросе — раскладывает проверенный архив; заработает после перезапуска"""
    global UPD, UPD_DATA
    if not UPD_DATA: return "обновление ещё не скачано"
    data, v = UPD_DATA, UPD.get("ver")
    try:
        import io, tarfile
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            for m in t.getmembers():
                f = m.name.split("/", 1)[-1]
                if not m.isfile() or "/" in f: continue
                dst = os.path.join(APPDIR, f) if f in ("niiiiii_connect.py", "ui.html", "icon.png") else os.path.join(os.path.dirname(APPDIR), "bin", f) if f in ("geoip.dat", "geosite.dat") else None
                if not dst: continue
                tmp = dst + ".new"
                with open(tmp, "wb") as o: o.write(t.extractfile(m).read())
                os.replace(tmp, dst)
        UPD = {"ver": v, "ready": True}; UPD_DATA = None; log("обновление", v, "установлено, работает после перезапуска")
    except Exception as e: log("установка обновления:", e); return str(e)
    return None


SUBL = threading.Lock()


def sub_due(fresh=False):
    """12.12 (владелец: «почему он сам не обновляет при подключении или каждый час»): подписки обновляются сами, как в Windows —
    раз в profile-update-interval часов (сервер шлёт 1), без заголовка раз в 12; при подключении (fresh) — если старше 10 минут;
    после неудачи не чаще раза в 10 минут. Сменился ключ или адрес выбранного сервера при включённом подключении — переподключает"""
    with SUBL:
        cur = lambda: next((json.dumps(x, sort_keys=True) for x in ST.srvs if srvkey(x) == ST.set.get("line")), None)
        before, now_, got = cur(), now(), False
        for sb in list(ST.subs):
            if sb.get("id") == MANUAL or not sb.get("url"): continue
            every = 600e3 if fresh else 3600e3 * (sb.get("hours") or 12)
            if now_ - (sb.get("updated") or 0) < every or now_ - (sb.get("tried") or 0) < 600e3: continue
            sb["tried"] = now_
            if ST.update(sb) is None: got = True
        if not got: return
        log("подписки обновлены сами")
        if CORE.on and before is not None and cur() != before: log("сервер в подписке изменился — переподключаю"); CORE.connect(ST.set.get("line"))
    threading.Thread(target=ping_all, daemon=True).start()


def sub_loop():
    time.sleep(20)
    while True:
        try: sub_due()
        except Exception as e: log(f"автообновление подписок: {e}", lv="w")
        try:
            e = geo_fetch(cur_prof(ST))
            if e: log("базы списков:", e, lv="w")
        except Exception as e: log("базы списков:", e, lv="w")
        time.sleep(600)


def upd_loop():
    time.sleep(30)
    while True:
        upd_check(); time.sleep(3 * 3600)
ST = CORE = None
PINGS = {}
REAL = {}          # 13.12: srvkey -> время замера реальной задержки (быстрый пинг её 10 минут не перезаписывает)


def phys_iface():
    """настоящий сетевой интерфейс (для замера в режиме TUN): Linux — маршрут по умолчанию не через tun, macOS — route get default"""
    try:
        if MAC:
            r = run("route", "-n", "get", "default", t=3); m = re.search(r"interface:\s*(\S+)", r.stdout if r else "")
            return m[1] if m and not m[1].startswith("utun") else None
        r = run("ip", "-4", "route", "show", "default", t=3)
        for m in re.finditer(r"dev (\S+)", r.stdout if r else ""):
            if not re.match(r"(tun|Niiiiii|utun|wg)", m[1]): return m[1]
    except Exception: pass
    return None


def real_delay(sv, ifn=None):
    """13.12 (владелец выбрал «Реальная задержка»): за сколько мс через сервер открывается gstatic generate_204 — временное ядро
    с конфигом «Весь трафик» и единственным входом HTTP-прокси с паролем на 127.0.0.1. None — не открылось"""
    import copy, tempfile
    xr = xray_path()
    if not xr: return None
    st2 = copy.copy(ST); st2.set = dict(ST.set, mode="global", route={"cur": "all", "my": []})
    c = build(st2, sv); prt = free_port(); user, pw = secrets.token_hex(6), secrets.token_hex(16)
    c["inbounds"] = [{"tag": "rd-in", "protocol": "http", "listen": "127.0.0.1", "port": prt, "settings": {"accounts": [{"user": user, "pass": pw}]}}]
    for k in ("api", "stats", "policy"): c.pop(k, None)
    rt = c.get("routing") or {}; rt["rules"] = [r for r in rt.get("rules", []) if "inboundTag" not in r]
    c["log"] = {"loglevel": "none"}
    if ifn:
        for ob in c.get("outbounds", []):
            if ob.get("protocol") in ("blackhole", "dns"): continue
            so = ob.setdefault("streamSettings", {}).setdefault("sockopt", {})
            if "dialerProxy" not in so: so["interface"] = ifn
    fd, f = tempfile.mkstemp(prefix="nc-rd-", suffix=".json"); os.close(fd)
    with open(f, "w", encoding="utf-8") as h: json.dump(c, h)
    env = dict(os.environ, XRAY_LOCATION_ASSET=asset_dir(xr, cur_prof(ST, sv)))
    p = subprocess.Popen([xr, "run", "-config", f], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        for _ in range(30):
            if p.poll() is not None: return None
            if tcp_ms("127.0.0.1", prt, 0.3) is not None: break
            time.sleep(0.15)
        else: return None
        op = urllib.request.build_opener(urllib.request.ProxyHandler({"https": f"http://{user}:{pw}@127.0.0.1:{prt}", "http": f"http://{user}:{pw}@127.0.0.1:{prt}"}))
        best = None
        for _ in range(2):
            t = time.time()
            try:
                with op.open(urllib.request.Request("https://www.gstatic.com/generate_204", headers={"Connection": "close"}), timeout=6) as r:
                    if r.status in (200, 204): ms = int((time.time() - t) * 1000); best = ms if best is None else min(best, ms)
            except Exception: pass
        return best
    finally:
        try: p.kill(); p.wait(3)
        except Exception: pass
        try: os.remove(f)
        except OSError: pass


def delay_all():
    ifn = phys_iface() if ST.set.get("tun") and CORE.on else None
    sem = threading.Semaphore(4)
    def one(x):
        with sem:
            k = srvkey(x)
            try: PINGS[k] = real_delay(x, ifn)
            except Exception: PINGS[k] = None
            REAL[k] = time.time()
    th = [threading.Thread(target=one, args=(x,), daemon=True) for x in list(ST.srvs)]
    for t in th: t.start()
    for t in th: t.join(40)


def state():
    st = ST; subs = []
    for sb in st.subs:
        subs.append({**{k: sb.get(k) for k in ("id", "name", "count", "updated", "error", "upload", "download", "total", "expire", "web", "support", "announce")}, "ours": ours(sb.get("url") or "")})
    return {"ver": VER, "os": OS_NAME, "on": CORE.on, "since": CORE.since, "line": st.set.get("line"), "set": {k: st.set.get(k) for k in ("mode", "tun", "socks", "http", "hwid", "auto", "autoupd", "rules", "route", "logv", "theme")}, "upd": UPD,
            "subs": subs, "srvs": [{"key": srvkey(x), "name": x["name"], "kind": x.get("kind", ""), "sub": x["sub"], "ping": PINGS.get(srvkey(x)), "real": srvkey(x) in REAL} for x in st.srvs],
            "core": bool(xray_path()), "pinged": PINGED, "subroute": next((x["routing"] for x in st.subs if x.get("routing")), None), "geo": geo_info()}


def geo_info():
    """1.2.0: базы выбранного профиля для экрана: есть ли свои адреса и когда скачаны (мс, 0 — встроенные)"""
    try:
        d = geo_dir(cur_prof(ST))[0]; f = os.path.join(d, "geosite.dat") if d else ""
        return {"own": bool(d), "t": int(os.path.getmtime(f) * 1000) if f and os.path.exists(f) else 0}
    except Exception: return {"own": False, "t": 0}


PINGED = False                       # первый замер закончен; до него в окне «…», а не «нет связи»


def ping_all():
    global PINGED
    by = {srvkey(x): ends(x, True) for x in ST.srvs}; res = {}
    def one(hp):
        res[hp] = min([v for v in (tcp_ms(hp[0], hp[1], 2.5) for _ in range(2)) if v is not None], default=None) if hp[0] else None
    th = [threading.Thread(target=one, args=(hp,), daemon=True) for hp in {e for v in by.values() for e in v}]
    for t in th: t.start()
    for t in th: t.join(8)
    for k, v in by.items():
        if time.time() - REAL.get(k, 0) > 600: PINGS[k] = min([res[e] for e in v if res.get(e) is not None], default=None)
    PINGED = True


class H(BaseHTTPRequestHandler):
    def log_message(s, *a): pass

    def send(s, code, body, ctype="application/json; charset=utf-8"):
        b = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        s.send_response(code); s.send_header("Content-Type", ctype); s.send_header("Cache-Control", "no-store")
        s.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; img-src 'self' data:; worker-src blob:"); s.end_headers(); s.wfile.write(b)

    def host_ok(s):     # 11.12, аудит: защита от подмены DNS (чужой сайт на 127.0.0.1) — только свой адрес
        return s.headers.get("Host") in (f"127.0.0.1:{s.server.server_port}", f"localhost:{s.server.server_port}")

    def do_GET(s):
        u = urllib.parse.urlsplit(s.path)
        if not s.host_ok(): return s.send(403, {"err": "нет доступа"})
        if u.path == "/" and urllib.parse.parse_qs(u.query).get("k", [""])[0] == TOKEN: return s.send(200, PAGE.replace("%TOKEN%", TOKEN).replace("%THEME%", ST.set.get("theme") if ST.set.get("theme") in ("light", "dark") else "").encode(), "text/html; charset=utf-8")
        s.send(404, {"err": "нет"})

    def do_POST(s):
        if not s.host_ok() or not secrets.compare_digest(s.headers.get("X-Key") or "", TOKEN) or s.headers.get("Origin") not in (None, f"http://127.0.0.1:{s.server.server_port}", f"http://localhost:{s.server.server_port}"): return s.send(403, {"err": "нет доступа"})
        try: a = json.loads(s.rfile.read(int(s.headers.get("Content-Length") or 0)) or b"{}")
        except ValueError: a = {}
        p = urllib.parse.urlsplit(s.path).path; err = None
        if p == "/api/state": pass
        elif p == "/api/add": err = ST.add(str(a.get("text", ""))); threading.Thread(target=ping_all, daemon=True).start()
        elif p == "/api/upd": err = upd_check(True)
        elif p == "/api/updget": err = upd_install()        # 13.12: «Установить» в запросе
        elif p == "/api/update":
            for sb in list(ST.subs):
                if a.get("id") and sb["id"] != a.get("id"): continue          # 12.12: одна подписка из «Все серверы»
                e = ST.update(sb); err = err or e
            threading.Thread(target=ping_all, daemon=True).start()
        elif p == "/api/remove": ST.remove(str(a.get("id")))
        elif p == "/api/rmsrv":                                                  # 12.12: свой сервер по одному (из подписки — только всю подписку)
            with ST.lock: ST.srvs = [x for x in ST.srvs if not (x["sub"] == MANUAL and srvkey(x) == str(a.get("key")))]
            ST.save()
        elif p == "/api/ping": ping_all()
        elif p == "/api/delay": delay_all()          # 13.12: реальная задержка
        elif p == "/api/select":
            ST.set["line"] = str(a.get("key")); ST.save()
            if CORE.on: err = CORE.connect(ST.set["line"])
        elif p == "/api/connect":
            err = CORE.connect()
            if not err: threading.Thread(target=sub_due, args=(True,), daemon=True).start()     # 12.12: и подписку свежей, вдруг ключ сменился
        elif p == "/api/disconnect": CORE.disconnect()
        elif p == "/api/set":
            if a.get("mode") in ("sub", "split", "global"):
                ST.set["mode"] = a["mode"]; ST.set["route"] = {**(ST.set.get("route") or {"my": []}), "cur": {"split": "blocked", "global": "all"}.get(a["mode"], "sub")}
            if isinstance(a.get("route"), dict):
                rr, e = rcheck(a["route"])
                if e: return s.send(200, {"err": e})
                ST.set["route"] = rr; ST.set["mode"] = {"blocked": "split", "all": "global"}.get(rr["cur"], "sub")
            for k in ("tun", "hwid", "auto", "autoupd"):
                if k in a: ST.set[k] = bool(a[k])
            if a.get("theme") in ("", "light", "dark"): ST.set["theme"] = a["theme"]          # 27.12 (T-65)
            if isinstance(a.get("rules"), dict): ST.set["rules"] = {k: str(a["rules"].get(k) or "")[:100000] for k in ("proxy", "direct", "block")}
            ST.save()
            if CORE.on and ("mode" in a or "tun" in a or "rules" in a or "route" in a): err = CORE.reconnect()
        elif p == "/api/rimport":
            pr, e = rimport(a.get("text"))
            return s.send(200, {"err": RERR.get(e, e)} if e else {"profile": pr})
        elif p == "/api/rexport":
            pr = next((x for x in (ST.set.get("route") or {}).get("my", []) if x.get("id") == a.get("id")), None)
            return s.send(200, {"link": rexport(pr)} if pr else {"err": "нет такого профиля"})
        elif p == "/api/stats": return s.send(200, CORE.stats() or {})
        elif p == "/api/log":            # 1.2.0: записи с уровнем, поиск; copy — текст с вырезанным, save — файл в «Загрузках»
            it = log_pick(a.get("lv") or "i", a.get("q"))
            if a.get("copy") or a.get("share"):           # share на ПК — файл в «Загрузках», на Android — окно «Поделиться»
                txt = rmask(log_text(it), mask_hosts())
                return s.send(200, {"text": txt} if a.get("copy") else {"file": log_save(txt)})
            return s.send(200, {"items": it[-500:], "logv": ST.set.get("logv") or 0, "log": log_text(it[-150:])})
        elif p == "/api/logv": err = logv_set(bool(a.get("on")))
        elif p == "/api/geo":
            err = geo_fetch(cur_prof(ST), force=True)
            if not err and CORE.on: err = CORE.reconnect()
        elif p == "/api/check":
            # заблокированный сайт идёт через выход, обычный на входе может уйти напрямую из России: проверяем оба
            pr = urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{ST.set['http']}"}) if CORE.on and not ST.set.get("tun") else urllib.request.ProxyHandler({})
            def trace(host):
                try:
                    t0 = time.perf_counter()
                    with urllib.request.build_opener(pr).open(f"https://{host}/cdn-cgi/trace", timeout=10 if CORE.on else 4) as r: tr = r.read().decode()
                    loc = re.search(r"loc=(\w+)", tr); return (loc[1] if loc else "?"), int((time.perf_counter() - t0) * 1000)
                except Exception: return None
            rest = trace("www.cloudflare.com")
            bl = (trace("chatgpt.com") or trace("x.com")) if CORE.on else None
            if bl: return s.send(200, {**state(), "check": {"loc": bl[0], "ms": bl[1], **({"rest": rest[0]} if rest else {})}})
            if rest: return s.send(200, {**state(), "check": {"loc": rest[0], "ms": rest[1], **({"blocked": "none"} if CORE.on else {})}})
            err = "проверка не прошла: нет ответа"
        elif p == "/api/restart":
            # перезапуск в новую версию: тот же порт и ключ, окно просто перезагрузится
            was = CORE.on; CORE.disconnect(); s.send(200, {"ok": True})
            def again():
                time.sleep(0.3); s.server.server_close()
                env = dict(os.environ, NC_TOKEN=TOKEN)
                os.execve(sys.executable, [sys.executable, os.path.join(APPDIR, "niiiiii_connect.py"), "--port", str(s.server.server_port), "--no-browser"] + (["--connect"] if was else []), env)
            threading.Thread(target=again, daemon=True).start(); return
        elif p == "/api/quit":
            CORE.disconnect(); s.send(200, {"ok": True}); threading.Thread(target=lambda: (time.sleep(0.3), os._exit(0)), daemon=True).start(); return
        else: return s.send(404, {"err": "нет"})
        s.send(200, {**state(), "err": err})


PAGE = open(os.path.join(APPDIR, "ui.html"), encoding="utf-8").read() if os.path.exists(os.path.join(APPDIR, "ui.html")) else "<h1>нет ui.html</h1>"


def open_window(url):
    for b in ("chromium", "chromium-browser", "google-chrome", "microsoft-edge", "brave-browser"):
        if shutil.which(b):
            subprocess.Popen([b, f"--app={url}", "--window-size=480,880"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True); return
    if MAC:
        for app in ("Google Chrome", "Microsoft Edge", "Brave Browser", "Chromium"):
            if os.path.isdir(f"/Applications/{app}.app"):
                subprocess.Popen(["open", "-na", app, "--args", f"--app={url}", "--window-size=480,880"]); return
    webbrowser.open(url)


def main():
    global ST, CORE
    a = sys.argv[1:]; port = int(a[a.index("--port") + 1]) if "--port" in a else 0
    ST = Store(); CORE = Core(ST); recover()
    lockf = P("ui.json"); old = jload("ui.json", {})
    if old.get("port") and tcp_ms("127.0.0.1", old["port"], 0.5) is not None and "--no-browser" not in a:
        open_window(f"http://127.0.0.1:{old['port']}/?k={old['k']}"); return       # уже запущена: просто открыть окно
    srv = ThreadingHTTPServer(("127.0.0.1", port), H); prt = srv.server_address[1]
    jsave("ui.json", {"port": prt, "k": TOKEN})
    def bye(*_): CORE.disconnect(); os._exit(0)
    signal.signal(signal.SIGTERM, bye); signal.signal(signal.SIGINT, bye)
    url = f"http://127.0.0.1:{prt}/?k={TOKEN}"; log("окно:", f"127.0.0.1:{prt}")
    print("Niiiiii Connect:", url, flush=True)
    threading.Thread(target=ping_all, daemon=True).start()
    threading.Thread(target=upd_loop, daemon=True).start(); threading.Thread(target=sub_loop, daemon=True).start(); threading.Thread(target=logv_loop, daemon=True).start()
    if (ST.set.get("auto") or "--connect" in a) and ST.srvs: threading.Thread(target=lambda: log("автоподключение:", CORE.connect() or "ок"), daemon=True).start()
    if "--no-browser" not in a: threading.Timer(0.4, open_window, [url]).start()
    try: srv.serve_forever()
    finally: bye()


if __name__ == "__main__":
    main()
