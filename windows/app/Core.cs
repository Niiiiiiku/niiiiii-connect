// Core.cs — подписки, ссылки серверов, списки и сборка конфига xray для NiiiiiiGame.exe (11.12, вместо make.py).
// Данные в папке программы (секрет: ключи): subs.json — подписки, servers.json — серверы из них, lists.json — свои списки.
// Подписка: JSON-массив полных конфигов (Niiiiii VPS и другие — как в INCY) или base64/текст со ссылками vless/vmess/trojan/ss/hysteria2.
// Заголовки как у Happ/INCY: profile-title, subscription-userinfo, profile-update-interval, routing (happ://routing/…/base64 профиля),
// support-url, profile-web-page-url, announce. HWID по умолчанию тот же, что у INCY (%APPDATA%\incy\hwid): кабинет отдаёт тот же ключ устройства.
// Базы geoip/geosite профиля маршрутизации — в geo\<хэш адресов>\ (XRAY_LOCATION_ASSET), без профиля — базы из папки программы.
// 1.2.0: правила, DNS и domainStrategy собирает Routing.Route (Routing.cs, общий с Linux/macOS и Android, примеры tests/routing/*.json);
// профиль — выбранный route.cur из settings.json («Как в подписке», «Заблокированное», «Весь трафик» или свой). Входы, TUN, mux, fragment — здесь.
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using D = System.Collections.Generic.Dictionary<string, object>;

namespace NiiiiiiGame
{
    public class Sub
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Url { get; set; }
        public long Updated { get; set; }
        public long Tried { get; set; }
        public int Hours { get; set; }
        public long Up { get; set; }
        public long Down { get; set; }
        public long Total { get; set; }
        public long Expire { get; set; }
        public int Count { get; set; }
        public string Routing { get; set; }      // профиль маршрутизации подписки: JSON после Routing.Import
        public int GeoH { get; set; }            // 1.2.0: заголовок routing-geo-update-interval, часы (0 — 72)
        public string Web { get; set; }
        public string Support { get; set; }
        public string Announce { get; set; }
        public string Error { get; set; }
    }
    public class Srv
    {
        public string Sub { get; set; }
        public string Name { get; set; }
        public string Json { get; set; }
        public string Link { get; set; }
        public string Host { get; set; }
        public int Port { get; set; }
        public string Kind { get; set; }
        public string Key { get { return Sub + "|" + Name; } }
    }
    public class Lists
    {
        public List<string> Proxy { get; set; }
        public List<string> Direct { get; set; }
        public List<string> Block { get; set; }
        public List<AppRule> Apps { get; set; }
        public Lists() { Proxy = new List<string>(); Direct = new List<string>(); Block = new List<string>(); Apps = new List<AppRule>(); }
    }
    // своя программа: полный путь к exe и куда её трафик (proxy / direct / block); в Xray — правило по имени процесса
    public class AppRule
    {
        public string Path { get; set; }
        public string Name { get; set; }
        public string Mode { get; set; }
    }
    // настройки сборки (из settings.json программы)
    public class Opt
    {
        public int Socks = 10870, Http = 10871, Api = 10872, MuxN = 8;
        public bool Lan, Sniff = true, Mux, Frag, Tun;
        public List<string> Games = new List<string>();   // папки игр (Steam, Epic…): всё, что запущено оттуда, — напрямую
        public string Mode = "sub", Ds = "sub", DnsRemote = "", DnsLocal = "", FragLen = "100-200", FragInt = "10-20", Log = "warning", LogFile = "", Access = "none";
        // 1.2.0: route {cur, my} из settings.json; Cur — вместо route.cur (замер задержки — "all"). Mode, Ds, DnsRemote, DnsLocal в Build больше не действуют:
        // «Расширенные» DNS и domainStrategy один раз переносятся в свой профиль «Мои настройки» (Routing.Migrate)
        public Dictionary<string, object> Route; public string Cur;
    }

    class Store
    {
        public const string Manual = "manual";
        public readonly string Dir;
        public static readonly JavaScriptSerializer J = new JavaScriptSerializer { MaxJsonLength = int.MaxValue, RecursionLimit = 1000 };
        public List<Sub> Subs = new List<Sub>();
        public List<Srv> Srvs = new List<Srv>();
        public Lists L = new Lists();
        public Store(string dir) { Dir = dir; Load(); }
        string P(string n) { return Path.Combine(Dir, n); }
        public bool Fresh { get { return !File.Exists(P("subs.json")); } }
        public void Load()
        {
            Subs = Read<List<Sub>>("subs.json") ?? new List<Sub>();
            Srvs = Read<List<Srv>>("servers.json") ?? new List<Srv>();
            L = Read<Lists>("lists.json") ?? new Lists(); if (L.Apps == null) L.Apps = new List<AppRule>();
            if (L.Proxy == null) L.Proxy = new List<string>(); if (L.Direct == null) L.Direct = new List<string>(); if (L.Block == null) L.Block = new List<string>();
        }
        T Read<T>(string n) where T : class { try { return J.Deserialize<T>(File.ReadAllText(P(n), Encoding.UTF8)); } catch { return null; } }
        public void Save() { lock (this) { Write("subs.json", Subs); Write("servers.json", Srvs); Write("lists.json", L); } }
        void Write(string n, object o) { var t = P(n + ".new"); File.WriteAllText(t, J.Serialize(o), new UTF8Encoding(false)); File.Copy(t, P(n), true); File.Delete(t); }
        public Sub Get(string id) { return Subs.FirstOrDefault(s => s.Id == id); }

        // ---------- HWID: как у INCY, свой или не отправлять ----------
        public string Hwid(string how)
        {
            if (how == "off") return null;
            try
            {
                var f = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"incy\hwid");
                if (how != "own" && File.Exists(f)) { var h = File.ReadAllText(f).Trim(); if (Regex.IsMatch(h, @"^[!-~]{4,128}$")) return h; }
            }
            catch { }
            var own = P("hwid");
            try { if (File.Exists(own)) return File.ReadAllText(own).Trim(); } catch { }
            var g = Guid.NewGuid().ToString().ToUpperInvariant(); File.WriteAllText(own, g); return g;
        }

        // ---------- добавление: ссылка на подписку или ссылки серверов ----------
        public static bool IsLink(string s) { return Regex.IsMatch(s.Trim(), @"^(vless|vmess|trojan|ss|hysteria2|hy2)://", RegexOptions.IgnoreCase); }
        public Sub AddSub(string url)
        {
            url = url.Trim();
            var old = Subs.FirstOrDefault(s => s.Url == url); if (old != null) return old;
            var id = Hex(Sha(url)).Substring(0, 10);
            var s2 = new Sub { Id = id, Url = url, Name = HostOf(url), Hours = 0, Routing = "" }; Subs.Add(s2); return s2;
        }
        // ссылки серверов вручную: группа «Мои серверы»; возвращает число добавленных
        public int AddLinks(string text)
        {
            var m = Get(Manual); if (m == null) { m = new Sub { Id = Manual, Name = "Мои серверы", Url = "", Routing = "" }; Subs.Add(m); }
            int n = 0;
            foreach (var raw in text.Split(new[] { '\r', '\n', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (!IsLink(raw)) continue;
                var sv = FromLink(Manual, raw.Trim()); if (sv == null) continue;
                sv.Name = Uniq(sv.Name, Srvs.Where(x => x.Sub == Manual).Select(x => x.Name)); Srvs.Add(sv); n++;
            }
            m.Count = Srvs.Count(x => x.Sub == Manual); m.Updated = Now(); return n;
        }
        public void Remove(string id) { Subs.RemoveAll(s => s.Id == id); Srvs.RemoveAll(s => s.Sub == id); }

        // ---------- обновление подписки (в фоне): null — успех, иначе текст ошибки ----------
        // 1.4.3 (T-89): без манифеста OSVersion отвечает 6.2, настоящая версия в реестре: 10 или 11 и номер сборки
        static string WinVer()
        {
            try { using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")) { int b = int.Parse(Convert.ToString(k.GetValue("CurrentBuildNumber"))); return (b >= 22000 ? "11." : "10.") + b; } }
            catch { return "10"; }
        }

        public string Update(Sub s, string ua, string hwid, bool insecure, IWebProxy proxy)
        {
            if (s.Id == Manual) return null;
            s.Tried = Now();
            string body; WebHeaderCollection h;
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
                var q = (HttpWebRequest)WebRequest.Create(s.Url);
                q.UserAgent = string.IsNullOrWhiteSpace(ua) ? "INCY/1.0 NiiiiiiConnect/" + System.Reflection.Assembly.GetExecutingAssembly().GetName().Version.ToString(3) + " (Windows)" : ua.Trim();
                q.Timeout = 25000; q.ReadWriteTimeout = 25000; q.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
                q.Proxy = proxy;
                if (hwid != null) { q.Headers["X-Hwid"] = hwid; q.Headers["X-Device-OS"] = "Windows"; q.Headers["X-Ver-OS"] = WinVer(); q.Headers["X-Device-Model"] = "Windows PC"; }
                if (insecure) q.ServerCertificateValidationCallback = (a, b, c, d) => true;
                using (var r = (HttpWebResponse)q.GetResponse()) using (var rd = new StreamReader(r.GetResponseStream(), Encoding.UTF8)) { body = rd.ReadToEnd(); h = r.Headers; }
            }
            catch (WebException e)
            {
                var r = e.Response as HttpWebResponse;
                s.Error = r != null ? "сервер подписки ответил " + (int)r.StatusCode : e.Status == WebExceptionStatus.TrustFailure ? "у сайта подписки недействительный сертификат. Можно разрешить ниже: «Принимать недействительный сертификат»" : e.Message;
                return s.Error;
            }
            catch (Exception e) { s.Error = e.Message; return s.Error; }

            var list = Parse(s.Id, body);
            if (list.Count == 0) { s.Error = "в ответе нет серверов"; return s.Error; }
            var t = Hdr(h, "profile-title"); if (t != "") s.Name = t;
            var ui = h["subscription-userinfo"];
            if (ui != null)
            {
                s.Up = Num(ui, "upload"); s.Down = Num(ui, "download"); s.Total = Num(ui, "total"); s.Expire = Num(ui, "expire");
            }
            int hours; if (int.TryParse((h["profile-update-interval"] ?? "").Trim(), out hours)) s.Hours = hours;
            s.Web = h["profile-web-page-url"] ?? ""; s.Support = h["support-url"] ?? ""; s.Announce = Hdr(h, "announce");
            // 1.2.0: заголовок по INCY — ссылка incy://, happ://, ://routing/… или голый base64; не профиль — прежний остаётся
            var ro = h["routing"] ?? "";
            if (ro.Trim() != "") { string re; var pr = NiiiiiiGame.Routing.Import(ro, out re); if (pr != null) s.Routing = NiiiiiiGame.Routing.ToJson(pr, false); }
            var gh = Hdr(h, "routing-geo-update-interval"); int ghv; if (Regex.IsMatch(gh, "^[0-9]+$") && int.TryParse(gh, out ghv)) s.GeoH = ghv;
            lock (this) { Srvs.RemoveAll(x => x.Sub == s.Id); Srvs.AddRange(list); }
            s.Count = list.Count; s.Updated = Now(); s.Error = ""; return null;
        }
        static string Hdr(WebHeaderCollection h, string k)
        {
            var v = (h[k] ?? "").Trim();
            if (v.StartsWith("base64:")) { try { v = Encoding.UTF8.GetString(B64(v.Substring(7))); } catch { } }
            return v;
        }
        static long Num(string s, string k) { var m = Regex.Match(s, k + @"\s*=\s*(\d+)"); long v; return m.Success && long.TryParse(m.Groups[1].Value, out v) ? v : 0; }

        public static List<Srv> Parse(string sub, string body)
        {
            var r = new List<Srv>(); body = (body ?? "").Trim().TrimStart('﻿');
            if (body.StartsWith("[") || body.StartsWith("{"))
            {
                object o; try { o = J.DeserializeObject(body); } catch { return r; }
                var arr = o is D ? new object[] { o } : Arr(o);
                foreach (var x in arr)
                {
                    var c = x as D; if (c == null || !c.ContainsKey("outbounds")) continue;
                    var name = Str(c, "remarks"); if (name == "") name = "Сервер " + (r.Count + 1);
                    var sv = new Srv { Sub = sub, Name = Uniq(name, r.Select(y => y.Name)), Json = J.Serialize(c), Kind = Kind(c) };
                    Entry(c, sv); r.Add(sv);
                }
                return r;
            }
            string text = body;
            if (!body.Contains("://")) { try { text = Encoding.UTF8.GetString(B64(body)); } catch { return r; } }
            foreach (var line in text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (!IsLink(line)) continue;
                var sv = FromLink(sub, line.Trim()); if (sv == null) continue;
                sv.Name = Uniq(sv.Name, r.Select(y => y.Name)); r.Add(sv);
            }
            return r;
        }
        static Srv FromLink(string sub, string link)
        {
            try
            {
                string name; var o = Outbound(link, out name);
                var sv = new Srv { Sub = sub, Name = name == "" ? "Сервер" : name, Link = link };
                var c = new D { { "outbounds", new List<object> { o } } };
                sv.Kind = Kind(c); Entry(c, sv); return sv;
            }
            catch { return null; }
        }
        // адрес входа для пинга: первый исходящий с адресом
        // 13.12 (владелец: «должен брать пинг текущего сервера»): все входы сервера из JSON (у подписки Niiiiii VPS — МСК и НСК),
        // пинг сервера — лучший из них: через него подключение и пойдёт. Раньше мерили только первый — при упавшем МСК везде «нет связи»
        // 13.12: пинг (tcp) — без входов Hysteria/WireGuard/TUIC и kcp/quic: они на UDP, а TCP-стук на их порт (8443) защита входа (vpn_guard «many ports») считает сканированием и банит адрес на час
        public static List<string> Ends(Srv sv, bool tcp = false)
        {
            var r = new List<string>();
            if (!string.IsNullOrEmpty(sv.Json))
                try
                {
                    var c = J.DeserializeObject(sv.Json) as D;
                    foreach (var x in Arr(c != null ? c.Get("outbounds") : null))
                    {
                        var o = x as D; if (o == null) continue; var pr = Str(o, "protocol");
                        if (pr == "freedom" || pr == "blackhole" || pr == "dns" || pr == "loopback") continue;
                        var ss = o.Get("streamSettings") as D; var nw = ss != null ? Str(ss, "network") : "";
                        if (tcp && (pr == "hysteria" || pr == "hysteria2" || pr == "wireguard" || pr == "tuic" || nw == "kcp" || nw == "quic" || nw == "hysteria")) continue;
                        var s = o.Get("settings") as D; if (s == null) continue;
                        var vs = Arr(s.Get("vnext")).Concat(Arr(s.Get("servers"))).OfType<D>().ToList(); if (vs.Count == 0) vs.Add(s);
                        foreach (var v in vs) { var a = Str(v, "address"); int p; if (a == "") continue; var e = a + ":" + (int.TryParse(Str(v, "port"), out p) ? p : 443); if (!r.Contains(e)) r.Add(e); }
                    }
                }
                catch { }
            if (r.Count == 0 && !string.IsNullOrEmpty(sv.Host)) r.Add(sv.Host + ":" + sv.Port);
            return r;
        }
        static void Entry(D c, Srv sv)
        {
            foreach (var x in Arr(c.Get("outbounds")))
            {
                var o = x as D; if (o == null) continue; var s = o.Get("settings") as D; if (s == null) continue;
                var v = Arr(s.Get("vnext")).Concat(Arr(s.Get("servers"))).FirstOrDefault() as D ?? s;
                var a = Str(v, "address"); if (a == "") continue;
                sv.Host = a; int p; sv.Port = int.TryParse(Str(v, "port"), out p) ? p : 443; return;
            }
            sv.Host = ""; sv.Port = 0;
        }
        static string Kind(D c)
        {
            var o = Arr(c.Get("outbounds")).OfType<D>().FirstOrDefault(x => Str(x, "protocol") != "freedom" && Str(x, "protocol") != "blackhole");
            if (o == null) return "";
            var p = Str(o, "protocol"); var ss = o.Get("streamSettings") as D;
            var sec = ss != null ? Str(ss, "security") : ""; var net = ss != null ? Str(ss, "network") : "";
            var n = p == "vless" ? "VLESS" : p == "vmess" ? "VMess" : p == "trojan" ? "Trojan" : p == "shadowsocks" ? "Shadowsocks" : p == "hysteria" ? "Hysteria 2" : p == "wireguard" ? "WireGuard" : p;
            if (p != "hysteria" && sec == "reality") n += " Reality"; else if (p != "hysteria" && sec == "tls") n += " TLS";
            if (net != "" && net != "tcp" && net != "raw" && net != "hysteria") n += " · " + net;
            return n;
        }

        // ---------- ссылки → исходящий xray ----------
        public static D Outbound(string link, out string name)
        {
            name = "";
            int hash = link.IndexOf('#');
            if (hash >= 0) { name = Uri.UnescapeDataString(link.Substring(hash + 1).Replace("+", "%20")).Trim(); link = link.Substring(0, hash); }
            var m = Regex.Match(link, @"^([a-zA-Z0-9]+)://(.*)$"); if (!m.Success) throw new Exception("не ссылка");
            var sch = m.Groups[1].Value.ToLowerInvariant(); var rest = m.Groups[2].Value;
            if (sch == "vmess")
            {
                var v = J.DeserializeObject(Encoding.UTF8.GetString(B64(rest))) as D;
                if (name == "") name = Str(v, "ps");
                var q0 = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    { "type", Str(v, "net") }, { "headerType", Str(v, "type") }, { "host", Str(v, "host") }, { "path", Str(v, "path") },
                    { "security", Str(v, "tls") }, { "sni", Str(v, "sni") }, { "alpn", Str(v, "alpn") }, { "fp", Str(v, "fp") }
                };
                if (q0["type"] == "grpc") q0["serviceName"] = Str(v, "path");
                int aid; int.TryParse(Str(v, "aid"), out aid);
                return new D {
                    { "protocol", "vmess" },
                    { "settings", new D { { "vnext", new List<object> { new D { { "address", Str(v, "add") }, { "port", Port(Str(v, "port")) },
                        { "users", new List<object> { new D { { "id", Str(v, "id") }, { "alterId", aid }, { "security", Str(v, "scy") == "" ? "auto" : Str(v, "scy") } } } } } } } } },
                    { "streamSettings", Stream(q0, "none") } };
            }
            string query = ""; int qi = rest.IndexOf('?'); if (qi >= 0) { query = rest.Substring(qi + 1); rest = rest.Substring(0, qi); }
            rest = rest.TrimEnd('/');
            string user = ""; int at = rest.LastIndexOf('@');
            if (at >= 0) { user = Uri.UnescapeDataString(rest.Substring(0, at)); rest = rest.Substring(at + 1); }
            else if (sch == "ss") { var dec = Encoding.UTF8.GetString(B64(rest)); at = dec.LastIndexOf('@'); user = dec.Substring(0, at); rest = dec.Substring(at + 1); }
            string host; int port;
            if (rest.StartsWith("[")) { int e = rest.IndexOf(']'); host = rest.Substring(1, e - 1); port = Port(rest.Substring(e + 1).TrimStart(':')); }
            else { int c = rest.LastIndexOf(':'); host = c >= 0 ? rest.Substring(0, c) : rest; port = c >= 0 ? Port(rest.Substring(c + 1)) : 443; }
            var q = Query(query);
            if (name == "") name = host;
            switch (sch)
            {
                case "vless":
                    var u = new D { { "id", user }, { "encryption", Q(q, "encryption", "none") } };
                    if (Q(q, "flow", "") != "") u["flow"] = q["flow"];
                    return new D { { "protocol", "vless" }, { "settings", new D { { "vnext", new List<object> { new D { { "address", host }, { "port", port }, { "users", new List<object> { u } } } } } } }, { "streamSettings", Stream(q, "none") } };
                case "trojan":
                    return new D { { "protocol", "trojan" }, { "settings", new D { { "servers", new List<object> { new D { { "address", host }, { "port", port }, { "password", user } } } } } }, { "streamSettings", Stream(q, "tls") } };
                case "ss":
                    string method = "", pass = "";
                    var mp = user.Contains(':') ? user : Encoding.UTF8.GetString(B64(user));
                    int ci = mp.IndexOf(':'); method = mp.Substring(0, ci); pass = mp.Substring(ci + 1);
                    return new D { { "protocol", "shadowsocks" }, { "settings", new D { { "servers", new List<object> { new D { { "address", host }, { "port", port }, { "method", method }, { "password", pass } } } } } }, { "streamSettings", Stream(q, "none") } };
                case "hysteria2":
                case "hy2":
                    var tls = new D { { "serverName", Q(q, "sni", host) }, { "alpn", new List<object> { "h3" } } };
                    if (Q(q, "insecure", "0") == "1") tls["allowInsecure"] = true;
                    if (Q(q, "pinSHA256", "") != "") tls["pinnedPeerCertSha256"] = q["pinSHA256"];
                    var st = new D { { "network", "hysteria" }, { "security", "tls" }, { "tlsSettings", tls }, { "hysteriaSettings", new D { { "version", 2 }, { "auth", user } } } };
                    if (Q(q, "obfs", "") == "salamander") st["finalmask"] = new D { { "udp", new List<object> { new D { { "type", "salamander" }, { "settings", new D { { "password", Q(q, "obfs-password", "") } } } } } } };
                    return new D { { "protocol", "hysteria" }, { "settings", new D { { "address", host }, { "port", port }, { "version", 2 } } }, { "streamSettings", st } };
            }
            throw new Exception("протокол не поддерживается: " + sch);
        }
        static D Stream(Dictionary<string, string> q, string defSec)
        {
            var net = Q(q, "type", "tcp"); if (net == "") net = "tcp"; if (net == "splithttp") net = "xhttp";
            var sec = Q(q, "security", defSec); if (sec == "") sec = defSec;
            var s = new D { { "network", net }, { "security", sec } };
            string path = Q(q, "path", ""), host = Q(q, "host", "");
            switch (net)
            {
                case "tcp": case "raw":
                    if (Q(q, "headerType", "") == "http")
                        s["tcpSettings"] = new D { { "header", new D { { "type", "http" }, { "request", new D { { "path", new List<object> { path == "" ? "/" : path } }, { "headers", new D { { "Host", new List<object> { host } } } } } } } } };
                    break;
                case "ws": s["wsSettings"] = new D { { "path", path == "" ? "/" : path }, { "host", host } }; break;
                case "httpupgrade": s["httpupgradeSettings"] = new D { { "path", path == "" ? "/" : path }, { "host", host } }; break;
                case "grpc":
                    s["grpcSettings"] = new D { { "serviceName", Q(q, "serviceName", "") }, { "multiMode", Q(q, "mode", "") == "multi" } };
                    if (Q(q, "authority", "") != "") ((D)s["grpcSettings"])["authority"] = q["authority"]; break;
                case "xhttp":
                    var x = new D { { "path", path == "" ? "/" : path }, { "mode", Q(q, "mode", "auto") } }; if (host != "") x["host"] = host;
                    if (Q(q, "extra", "") != "") { try { x["extra"] = J.DeserializeObject(q["extra"]); } catch { } }
                    s["xhttpSettings"] = x; break;
                case "kcp": case "mkcp":
                    s["network"] = "kcp"; s["kcpSettings"] = new D { { "header", new D { { "type", Q(q, "headerType", "none") } } }, { "seed", Q(q, "seed", "") } }; break;
            }
            if (sec == "tls")
            {
                var t = new D { { "serverName", Q(q, "sni", host) }, { "fingerprint", Q(q, "fp", "chrome") } };
                if (Q(q, "alpn", "") != "") t["alpn"] = q["alpn"].Split(',').Cast<object>().ToList();
                if (Q(q, "allowInsecure", "0") == "1" || Q(q, "insecure", "0") == "1") t["allowInsecure"] = true;
                if (Q(q, "pcs", "") != "") t["pinnedPeerCertSha256"] = q["pcs"];
                if (Q(q, "ech", "") != "") t["echConfigList"] = q["ech"];
                s["tlsSettings"] = t;
            }
            else if (sec == "reality")
            {
                var t = new D { { "serverName", Q(q, "sni", "") }, { "fingerprint", Q(q, "fp", "chrome") }, { "publicKey", Q(q, "pbk", "") }, { "shortId", Q(q, "sid", "") } };
                if (Q(q, "spx", "") != "") t["spiderX"] = q["spx"];
                if (Q(q, "pqv", "") != "") t["mldsa65Verify"] = q["pqv"];
                s["realitySettings"] = t;
            }
            return s;
        }
        static Dictionary<string, string> Query(string q)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in q.Split('&'))
            {
                if (p == "") continue; int e = p.IndexOf('=');
                var k = Uri.UnescapeDataString(e >= 0 ? p.Substring(0, e) : p); var v = e >= 0 ? Uri.UnescapeDataString(p.Substring(e + 1)) : "";
                d[k] = v;
            }
            return d;
        }
        static string Q(Dictionary<string, string> q, string k, string def) { string v; return q.TryGetValue(k, out v) && v != null ? v : def; }
        static int Port(string s) { int p; return int.TryParse(s.Trim(), out p) ? p : 443; }

        // ---------- профиль маршрутизации подписки (формат INCY/Happ) ----------
        // профиль подписки сервера, иначе первый в подписках; проверяется как импорт (сохранённое 1.1.x — сырой JSON заголовка)
        public D Profile(Srv sv)
        {
            var s = sv != null ? Get(sv.Sub) : null;
            var raw = s != null && !string.IsNullOrEmpty(s.Routing) ? s.Routing : Subs.Where(x => !string.IsNullOrEmpty(x.Routing)).Select(x => x.Routing).FirstOrDefault();
            if (raw == null) return null;
            string e; return NiiiiiiGame.Routing.Import(raw, out e);
        }
        static D SubProf(Sub x) { string e; return string.IsNullOrEmpty(x.Routing) ? null : NiiiiiiGame.Routing.Import(x.Routing, out e); }
        public static Dictionary<string, object> DefRoute() { return new D { { "cur", "sub" }, { "my", new List<object>() } }; }
        // профиль, по которому идут правила сервера при выбранном route (как cur_prof эталона): из него берутся адреса баз; null — без профиля
        public D CurProf(Srv sv, Dictionary<string, object> route, string cur = null)
        {
            var rs = route ?? DefRoute(); string kind; bool mine;
            return NiiiiiiGame.Routing.Pick(new D { { "cur", cur ?? (object)NiiiiiiGame.Routing.Get(rs, "cur") }, { "my", NiiiiiiGame.Routing.Get(rs, "my") }, { "sub", Profile(sv) },
                { "json", sv != null && !string.IsNullOrEmpty(sv.Json) } }, out kind, out mine);
        }
        // папка баз профиля geo\<хэш адресов>; "" — у профиля нет своих адресов баз
        string GeoPath(D prof)
        {
            string gi = NiiiiiiGame.Routing.Doh(NiiiiiiGame.Routing.Str(prof, "Geoipurl")), gs = NiiiiiiGame.Routing.Doh(NiiiiiiGame.Routing.Str(prof, "Geositeurl"));
            return gi != "" && gs != "" ? Path.Combine(Dir, "geo", Hex(Sha(gi + "\n" + gs)).Substring(0, 8)) : "";
        }
        // папка баз для ядра (XRAY_LOCATION_ASSET): базы профиля, пока не скачаны — папка программы
        public string GeoDir(D prof)
        {
            var d = GeoPath(prof);
            return d != "" && File.Exists(Path.Combine(d, "geoip.dat")) && File.Exists(Path.Combine(d, "geosite.dat")) ? d : Dir;
        }
        // для экрана: есть ли у профиля свои базы и когда скачаны (мс, 0 — нет), как geo_info эталона
        public long GeoTime(D prof, out bool own)
        {
            var d = GeoPath(prof); own = d != ""; var f = own ? Path.Combine(d, "geosite.dat") : "";
            return f != "" && File.Exists(f) ? (long)(File.GetLastWriteTimeUtc(f) - new DateTime(1970, 1, 1)).TotalMilliseconds : 0;
        }
        // интервал обновления баз: routing-geo-update-interval подписки с этим профилем (1–8760 ч), иначе 72 ч
        int GeoHours(D prof)
        {
            foreach (var s in Subs)
            {
                if (string.IsNullOrEmpty(s.Routing) || s.GeoH <= 0 || s.GeoH > 8760) continue;
                string e; if (NiiiiiiGame.Routing.Eq(NiiiiiiGame.Routing.Import(s.Routing, out e), prof)) return s.GeoH;
            }
            return 72;
        }
        public const int GeoMax = 30 * 1024 * 1024;
        // скачать базы профиля, если их нет или они старше интервала (force — «Обновить сейчас»); null — ничего не делали или успех (got — скачано).
        // Файл до 30 МБ скачивается рядом (.new) и подменяется, при ошибке остаются прежние
        public string FetchGeo(D prof, IWebProxy proxy, bool force, out bool got)
        {
            got = false; var d = GeoPath(prof); if (d == "") return null;
            string gi = NiiiiiiGame.Routing.Doh(NiiiiiiGame.Routing.Str(prof, "Geoipurl")), gs = NiiiiiiGame.Routing.Doh(NiiiiiiGame.Routing.Str(prof, "Geositeurl"));
            int hours = GeoHours(prof); Directory.CreateDirectory(d);
            foreach (var pair in new[] { new[] { gi, "geoip.dat" }, new[] { gs, "geosite.dat" } })
            {
                var f = Path.Combine(d, pair[1]);
                if (!force && File.Exists(f) && (DateTime.Now - File.GetLastWriteTime(f)).TotalHours < hours) continue;
                try
                {
                    ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
                    var q = (HttpWebRequest)WebRequest.Create(pair[0]); q.Proxy = proxy; q.Timeout = 180000; q.ReadWriteTimeout = 180000; q.UserAgent = "NiiiiiiConnect/1.2.0 (Windows)";
                    var ms = new MemoryStream(); var buf = new byte[65536];
                    using (var r = q.GetResponse()) using (var st = r.GetResponseStream())
                        for (int k; (k = st.Read(buf, 0, buf.Length)) > 0; ) { ms.Write(buf, 0, k); if (ms.Length > GeoMax) break; }
                    if (ms.Length < 1000 || ms.Length > GeoMax) return "база " + pair[1] + ": неверный размер";
                    File.WriteAllBytes(f + ".new", ms.ToArray()); File.Copy(f + ".new", f, true); File.Delete(f + ".new"); got = true;
                }
                catch (Exception e) { try { File.Delete(f + ".new"); } catch { } return "база " + pair[1] + ": " + e.Message; }
            }
            return null;
        }

        // ---------- сборка конфига xray ----------
        // входные данные Routing.Route для сервера: правила JSON-сервера, свои списки и программы (process), игры, адреса входов всех серверов
        public D Build(Srv sv, Opt o, out string geo)
        {
            var prof = Profile(sv); var rs = o.Route ?? DefRoute(); var cur = o.Cur ?? (object)NiiiiiiGame.Routing.Get(rs, "cur");
            bool json = !string.IsNullOrEmpty(sv.Json);
            geo = GeoDir(CurProf(sv, rs, o.Cur));
            D c; string proxyT; var jrules = new List<object>(); string jds = "";
            if (json)
            {
                c = (D)J.DeserializeObject(sv.Json); c.Remove("meta"); c.Remove("remarks");
                var r = c.Get("routing") as D; if (r == null) c["routing"] = r = new D();
                var rules = Arr(r.Get("rules")).OfType<D>().Where(x => !x.ContainsKey("inboundTag")).ToList();
                proxyT = Target(rules.LastOrDefault(IsCatchAll)) ?? "o:" + FirstProxy(c);
                jrules = rules.Cast<object>().ToList(); jds = Str(r, "domainStrategy");
            }
            else
            {
                string name; var ob = Outbound(sv.Link, out name); ob["tag"] = "proxy";
                c = new D { { "outbounds", new List<object> { ob } }, { "routing", new D() } }; proxyT = "o:proxy";
            }
            var outs = Arr(c["outbounds"]).OfType<D>().ToList();
            string direct = Tag(outs, "freedom", "direct"), block = Tag(outs, "blackhole", "block");
            if (!outs.Any(x => Str(x, "tag") == direct)) outs.Add(new D { { "tag", direct }, { "protocol", "freedom" } });
            if (!outs.Any(x => Str(x, "tag") == block)) outs.Add(new D { { "tag", block }, { "protocol", "blackhole" } });
            if (!outs.Any(x => Str(x, "protocol") == "dns")) outs.Add(new D { { "tag", "dns-out" }, { "protocol", "dns" } });
            string dnsOut = Str(outs.First(x => Str(x, "protocol") == "dns"), "tag");

            // место платформы (mid): свои программы — выше списков сайтов (Xray узнаёт процесс по порту подключения к прокси)
            var mid = new List<object>();
            foreach (var pr in new[] { new { M = "block", T = "o:" + block }, new { M = "direct", T = "o:" + direct }, new { M = "proxy", T = proxyT } })
            {
                var names = L.Apps.Where(x => x.Mode == pr.M && !string.IsNullOrEmpty(x.Path)).Select(x => System.IO.Path.GetFileName(x.Path)).SelectMany(n => new[] { n, n.ToLowerInvariant() }).Distinct().ToList();   // и как есть, и строчными: регистр имени процесса может не совпасть
                if (names.Count > 0) { var r = Rule(pr.T, null, null); r["process"] = names.Cast<object>().ToList(); mid.Add(r); }
            }
            // игры — напрямую, ниже своих программ (их режим главнее): игра, взявшая прокси Windows, иначе уходит к своим серверам через заграницу.
            // Xray сравнивает путь процесса с папкой (окончание «\\»), с учётом регистра
            if (o.Games.Count > 0) { var r = Rule("o:" + direct, null, null); r["process"] = o.Games.Cast<object>().ToList(); mid.Add(r); }
            // 13.12 (в TUN SSH с ПК на входы зависал — адрес входа уходил в туннель): адреса входов всех серверов — напрямую (их правило ставит Routing.Route первым)
            var ends = Srvs.SelectMany(x => Ends(x)).Select(e => { int k = e.LastIndexOf(':'); return (object)(k > 0 ? e.Substring(0, k) : e); }).ToList();
            var near = new List<object>(); foreach (var x in Subs) NiiiiiiGame.Routing.Near(x.Url, SubProf(x), near);     // 1.3.4: сайт поставщика — напрямую
            var route = NiiiiiiGame.Routing.Route(new D {
                { "cur", cur }, { "my", NiiiiiiGame.Routing.Get(rs, "my") }, { "sub", prof }, { "json", json }, { "json_rules", jrules }, { "json_ds", jds },
                { "own", new D { { "block", string.Join("\n", L.Block) }, { "direct", string.Join("\n", L.Direct) }, { "proxy", string.Join("\n", L.Proxy) } } },
                { "ends", ends }, { "near", near }, { "tags", new D { { "proxy", proxyT }, { "direct", direct }, { "block", block }, { "dns", dnsOut } } }, { "mid", mid }, { "apps", new List<object>() } });
            var rt = (D)c["routing"];
            var top = new List<object> { new D { { "type", "field" }, { "inboundTag", new List<object> { "api-in" } }, { "outboundTag", "api" } } };
            top.AddRange((List<object>)route["rules"]);
            rt["rules"] = top; rt["domainStrategy"] = route["domainStrategy"];
            if (route["dns"] != null) c["dns"] = route["dns"];      // null — DNS JSON-сервера как есть

            // мультиплекс и фрагментация TLS для исходящих через сервер
            foreach (var x in outs)
            {
                var p = Str(x, "protocol"); if (p != "vless" && p != "vmess" && p != "trojan" && p != "shadowsocks") continue;
                var ss = x.Get("streamSettings") as D; if (ss == null) x["streamSettings"] = ss = new D();
                bool vision = Json(x).Contains("xtls-rprx-vision");
                if (o.Mux && !vision && Str(ss, "network") != "xhttp") x["mux"] = new D { { "enabled", true }, { "concurrency", o.MuxN } };
                if (o.Frag && (Str(ss, "network") == "" || Str(ss, "network") == "tcp" || Str(ss, "network") == "raw" || Str(ss, "network") == "ws"))
                {
                    var so = ss.Get("sockopt") as D; if (so == null) ss["sockopt"] = so = new D(); so["dialerProxy"] = "frag-out";
                }
            }
            if (o.Frag) outs.Add(new D { { "tag", "frag-out" }, { "protocol", "freedom" }, { "settings", new D { { "fragment", new D { { "packets", "tlshello" }, { "length", o.FragLen }, { "interval", o.FragInt } } } } } });
            c["outbounds"] = outs.Cast<object>().ToList();

            // входы, статистика, журнал
            var sn = new D { { "enabled", o.Sniff }, { "destOverride", new List<object> { "http", "tls", "quic" } }, { "routeOnly", true } };
            var lis = o.Lan ? "0.0.0.0" : "127.0.0.1";
            c["inbounds"] = new List<object> {
                new D { { "tag", "socks-in" }, { "protocol", "socks" }, { "listen", lis }, { "port", o.Socks }, { "settings", new D { { "udp", true }, { "auth", "noauth" } } }, { "sniffing", sn } },
                new D { { "tag", "http-in" }, { "protocol", "http" }, { "listen", lis }, { "port", o.Http }, { "settings", new D() }, { "sniffing", sn } },
                new D { { "tag", "api-in" }, { "protocol", "dokodemo-door" }, { "listen", "127.0.0.1" }, { "port", o.Api }, { "settings", new D { { "address", "127.0.0.1" } } } } };
            // режим TUN (wintun.dll рядом с xray.exe, нужны права администратора): весь трафик ПК — в ядро, маршруты и привязку исходящих
            // к настоящему адаптеру Xray делает сам (autoSystemRoutingTable, autoOutboundsInterface); DNS Windows — через адаптер в DNS ядра
            if (o.Tun)
            {
                ((List<object>)c["inbounds"]).Add(new D { { "tag", "tun-in" }, { "protocol", "tun" }, { "sniffing", sn }, { "settings", new D {
                    { "name", "Niiiiii" }, { "desc", "Niiiiii Connect" }, { "mtu", 1500 },
                    { "gateway", new List<object> { "172.19.0.1/30", "fdfe:dcba:9876::1/126" } }, { "dns", new List<object> { "1.1.1.1" } },
                    { "autoSystemRoutingTable", new List<object> { "0.0.0.0/0", "::/0" } }, { "autoOutboundsInterface", "auto" },
                    { "autoSystemWfpBlockLeak", new List<object> { "dns", "misconfigtun" } } } } });
                var rl = Arr(rt["rules"]).ToList();
                rl.Insert(1, new D { { "type", "field" }, { "inboundTag", new List<object> { "tun-in" } }, { "port", "53" }, { "outboundTag", dnsOut } });
                rt["rules"] = rl;
            }
            c["api"] = new D { { "tag", "api" }, { "services", new List<object> { "StatsService", "HandlerService" } } }; c["stats"] = new D();
            c["policy"] = new D { { "system", new D { { "statsOutboundUplink", true }, { "statsOutboundDownlink", true } } } };
            c["log"] = new D { { "loglevel", o.Log }, { "error", o.LogFile }, { "access", string.IsNullOrEmpty(o.Access) ? "none" : o.Access } };
            return c;
        }
        // копия настроек с другим профилем: global → «Весь трафик» (замер задержки), split → «Заблокированное»
        public static Opt Clone(Opt o, string mode)
        {
            return new Opt { Socks = o.Socks, Http = o.Http, Api = o.Api, MuxN = o.MuxN, Lan = o.Lan, Sniff = o.Sniff, Mux = o.Mux, Frag = o.Frag, Mode = mode, Ds = o.Ds,
                DnsRemote = o.DnsRemote, DnsLocal = o.DnsLocal, FragLen = o.FragLen, FragInt = o.FragInt, Log = o.Log, LogFile = o.LogFile, Access = o.Access, Route = o.Route,
                Cur = mode == "global" ? "all" : mode == "split" ? "blocked" : o.Cur };
        }
        static bool IsCatchAll(D r)
        {
            return r.Keys.All(k => k == "type" || k == "network" || k == "outboundTag" || k == "balancerTag" || k == "ruleTag") && (r.ContainsKey("outboundTag") || r.ContainsKey("balancerTag"))
                && (!r.ContainsKey("network") || Str(r, "network").Replace(" ", "") == "tcp,udp" || Str(r, "network") == "udp,tcp");
        }
        static string Target(D r) { if (r == null) return null; return r.ContainsKey("balancerTag") ? "b:" + Str(r, "balancerTag") : "o:" + Str(r, "outboundTag"); }
        static string FirstProxy(D c) { var o = Arr(c["outbounds"]).OfType<D>().FirstOrDefault(x => Str(x, "protocol") != "freedom" && Str(x, "protocol") != "blackhole" && Str(x, "protocol") != "dns"); return o != null ? Str(o, "tag") : "proxy"; }
        static string Tag(List<D> outs, string proto, string def)
        {
            var o = outs.FirstOrDefault(x => Str(x, "protocol") == proto && Str(x, "tag") == def) ?? outs.FirstOrDefault(x => Str(x, "protocol") == proto);
            return o != null && Str(o, "tag") != "" ? Str(o, "tag") : def;
        }
        static D Rule(string target, IEnumerable<string> dom, IEnumerable<string> ip)
        {
            var r = new D { { "type", "field" } };
            if (dom != null) r["domain"] = dom.Cast<object>().ToList(); if (ip != null) r["ip"] = ip.Cast<object>().ToList();
            if (target.StartsWith("b:")) r["balancerTag"] = target.Substring(2); else r["outboundTag"] = target.Substring(2);
            return r;
        }
        static D Final(string target) { var r = Rule(target, null, null); r["network"] = "tcp,udp"; return r; }
        // строка своего списка так, как её поймёт ядро (Routing.Line: сайт.ru → domain:сайт.ru, IP и сети, geosite:/geoip:/full:/regexp:/keyword:); null — не понята или пустая
        public static string Check(string entry)
        {
            string v; var k = NiiiiiiGame.Routing.Line(entry, out v); return k == "dom" || k == "ip" ? v : null;
        }

        // ---------- мелочи ----------
        public static IEnumerable<object> Arr(object o) { var l = o as IEnumerable; if (l == null || o is string || o is IDictionary) return new object[0]; return l.Cast<object>(); }
        public static List<string> Strs(object o) { return Arr(o).Select(x => Convert.ToString(x)).Where(x => !string.IsNullOrWhiteSpace(x)).ToList(); }
        public static string Str(D d, string k) { object v; return d != null && d.TryGetValue(k, out v) && v != null ? Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) : ""; }
        public static string Json(object o) { return J.Serialize(o); }
        public static byte[] B64(string s) { s = s.Trim().Replace('-', '+').Replace('_', '/').Replace("\r", "").Replace("\n", ""); s += new string('=', (4 - s.Length % 4) % 4); return Convert.FromBase64String(s); }
        static byte[] Sha(string s) { using (var h = SHA256.Create()) return h.ComputeHash(Encoding.UTF8.GetBytes(s)); }
        static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }
        public static long Now() { return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalMilliseconds; }
        static string HostOf(string url) { try { return new Uri(url).Host; } catch { return "Подписка"; } }
        static string Uniq(string n, IEnumerable<string> have) { var h = new HashSet<string>(have); if (!h.Contains(n)) return n; for (int i = 2; ; i++) if (!h.Contains(n + " " + i)) return n + " " + i; }
    }

    static class DExt
    {
        public static object Get(this D d, string k) { object v; return d != null && d.TryGetValue(k, out v) ? v : null; }
    }
}
