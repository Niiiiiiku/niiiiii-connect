// Routing.cs — маршрутизация 1.2.0 на Windows: точный перенос раздела «маршрутизация 1.2.0» из apps/desktop/niiiiii_connect.py
// (route, rmigrate, rimport, rexport, rcheck, RERR, rmask и разбор строк списков). Общая с Routing.java (Android): одинаковый вход даёт
// одинаковый ответ, сверяется примерами tests/routing/cases.json и mask.json (bash tests/routing/run_cs.sh). Без файлов и сети.
// Профиль — в формате INCY/Happ (docs.incy.cc/en/routing) плюс наши поля id и RouteOrder.
// Свой строгий разбор JSON (как json.loads): JavaScriptSerializer принимает лишнее (одинарные кавычки, "\/Date()\/"), а импорт должен
// отвергать то же, что эталон. Вход route() может прийти и от JavaScriptSerializer: списки — любые IList (object[], ArrayList, List).
// Регулярки — только [0-9], [A-Za-z] (\d и \w в .NET — Unicode, в эталоне ASCII); strip() — набор пробелов Python, длины — в кодовых точках.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using D = System.Collections.Generic.Dictionary<string, object>;

namespace NiiiiiiGame
{
    public static class Routing
    {
        public const string DefOrder = "block-proxy-direct";
        public static readonly string[] DS = { "AsIs", "IPIfNonMatch", "IPOnDemand" };
        public static readonly string[] Lists = { "DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp" };
        static readonly string[] RU = { "geosite:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai" };
        public const int MaxLines = 2000;
        static readonly Regex IP4 = new Regex(@"^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$");
        static readonly Regex IP6 = new Regex(@"^[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}(/[0-9]{1,3})?$");
        static readonly Regex PFX = new Regex(@"^(geosite|domain|full|regexp|keyword|ext):.+$");
        static readonly Regex HOST = new Regex(@"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$");
        static readonly Regex SCHEME = new Regex(@"^[A-Za-z]+://");
        static readonly Regex PORT = new Regex(@":[0-9]+$");
        static readonly Regex DNSHOST = new Regex(@"^[A-Za-z0-9+.-]+://\[?([^/\]:?#]+)");
        static readonly Regex LINK = new Regex(@"^(?:[A-Za-z]*:)?//routing/(add|onadd|off)/?(.*)$", RegexOptions.Singleline);
        static readonly Regex ID = new Regex(@"^[A-Za-z0-9_-]{1,16}\z");
        static readonly IdnMapping Idn = new IdnMapping();

        /// <summary>«Заблокированное» без профиля подписки</summary>
        public static D Blocked()
        {
            return new D { { "Name", "Заблокированное" }, { "GlobalProxy", "false" }, { "ProxySites", new List<object> { "geosite:ru-blocked" } }, { "ProxyIp", new List<object> { "geoip:ru-blocked" } } };
        }
        public static bool Builtin(string cur) { return cur == "sub" || cur == "blocked" || cur == "all"; }
        public static bool InDS(string v) { return v != null && Array.IndexOf(DS, v) >= 0; }

        // ---------- строки списков ----------
        /// <summary>строка списка -> "dom" | "ip" (val — значение для ядра), null — пустая или комментарий, "bad" — не понята (rline)</summary>
        public static string Line(object x0, out string val)
        {
            var x = Strip(PyStr(x0)); val = x;
            if (x == "" || x.StartsWith("#", StringComparison.Ordinal)) return null;
            if (x.StartsWith("geoip:", StringComparison.Ordinal)) return x.Length > 6 ? "ip" : "bad";
            if (PFX.IsMatch(x)) return "dom";
            if (IP4.IsMatch(x) || IP6.IsMatch(x)) return "ip";
            var h = SCHEME.Replace(x, "", 1);
            int k = h.IndexOfAny(new[] { '/', '?', '#' }); if (k >= 0) h = h.Substring(0, k);
            h = PORT.Replace(h, "").ToLowerInvariant();
            if (h.StartsWith("*.", StringComparison.Ordinal)) h = h.Substring(2);
            h = h.Trim('.');
            if (IP4.IsMatch(h)) { val = h; return "ip"; }
            if (NonAscii(h))
            {
                try
                {
                    var ls = h.Split('.');
                    for (int i = 0; i < ls.Length; i++) if (NonAscii(ls[i])) ls[i] = Idn.GetAscii(ls[i]);
                    h = string.Join(".", ls);
                }
                catch { return "bad"; }
            }
            if (HOST.IsMatch(h)) { val = "domain:" + h; return "dom"; }
            return "bad";
        }
        /// <summary>список строк (IList) или текст -> домены, адреса, номера непонятых строк с 1; не больше MaxLines значащих (rsplit)</summary>
        public static void Split(object lines, List<string> dom, List<string> ip, List<int> bad)
        {
            var s = lines as string; IList src = s != null ? s.Split('\n') : AsList(lines);
            if (src == null) return;
            int n = 0;
            for (int i = 0; i < src.Count; i++)
            {
                string v; var r = Line(src[i], out v);
                if (r == null) continue;
                n++;
                if (n > MaxLines) break;
                if (r == "bad") { if (bad != null) bad.Add(i + 1); }
                else { var l = r == "dom" ? dom : ip; if (!l.Contains(v)) l.Add(v); }
            }
        }

        // ---------- профиль ----------
        /// <summary>строка профиля: bool -> "true"/"false", непустая строка — без пробелов по краям, иначе d (rstr)</summary>
        public static string Str(object p, string k, string d = "")
        {
            var v = Get(p as D, k);
            if (v is bool) return (bool)v ? "true" : "false";
            var s = v as string;
            return s != null && Strip(s) != "" ? Strip(s) : d;
        }
        public static bool IsIp(string s) { return (IP4.IsMatch(s) || IP6.IsMatch(s)) && s.IndexOf('/') < 0; }
        /// <summary>адрес DoH (только https://) или ""</summary>
        public static string Doh(string u) { return u != null && u.ToLowerInvariant().StartsWith("https://", StringComparison.Ordinal) ? u : ""; }
        /// <summary>DNS ядра из профиля: местный (DoU/DoH) для российских имён и сайта поставщика (near), остальное — через сервер</summary>
        public static D Dns(object p, List<string> near = null)
        {
            var loc = Str(p, "DomesticDNSType").ToLowerInvariant() == "doh" ? Doh(Str(p, "DomesticDNSDomain")) : "";
            loc = Or(loc, Or(Str(p, "DomesticDNSIP"), Or(Str(p, "DomesticDns"), "77.88.8.8")));
            string rem;
            if (Str(p, "RemoteDNSType").ToLowerInvariant() == "dou") rem = Or(Str(p, "RemoteDNSIP"), "1.1.1.1");
            else rem = Or(Doh(Str(p, "RemoteDNSDomain")), Or(Str(p, "RemoteDns"), "https://1.1.1.1/dns-query"));
            var ru = new List<object>(RU); if (near != null) foreach (var x in near) ru.Add(x);
            var d = new D { { "servers", new List<object> { new D { { "address", loc }, { "domains", ru }, { "skipFallback", true } }, rem } }, { "queryStrategy", "UseIPv4" } };
            var h = Get(p as D, "DnsHosts") as D;
            if (h != null)
            {
                var hh = new D();
                foreach (var kv in h) { var v = kv.Value as string; if (v != null && Strip(v) != "") hh[kv.Key] = v; }
                if (hh.Count > 0) d["hosts"] = hh;
            }
            return d;
        }
        static string DnsHost(string u)
        {
            var m = DNSHOST.Match(u);
            return m.Success && !IsIp(m.Groups[1].Value) ? m.Groups[1].Value.ToLowerInvariant() : "";
        }
        /// <summary>правила для самих DNS-серверов: местный напрямую, остальные через сервер</summary>
        static List<object> DnsIp(object p, string direct, string proxy)
        {
            var d = Dns(p); var sv = (List<object>)d["servers"]; var loc = (string)((D)sv[0])["address"]; var rem = (string)sv[1];
            var dip = new List<string> { "77.88.8.8", "77.88.8.1" };
            if (IsIp(loc) && !dip.Contains(loc)) dip.Insert(0, loc);
            var src = new List<string>(); if (IsIp(rem)) src.Add(rem); src.AddRange(new[] { "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4" });
            var pip = new List<string>(); foreach (var x in src) if (!dip.Contains(x) && !pip.Contains(x)) pip.Add(x);
            var r = new List<object>();
            if (DnsHost(loc) != "") r.Add(Rule(direct, new[] { "full:" + DnsHost(loc) }, null));
            r.Add(Rule(direct, null, dip));
            if (DnsHost(rem) != "") r.Add(Rule(proxy, new[] { "full:" + DnsHost(rem) }, null));
            r.Add(Rule(proxy, null, pip));
            return r;
        }
        /// <summary>порядок списков профиля: перестановка block, direct, proxy, иначе block-proxy-direct</summary>
        public static string Order(object p)
        {
            var o = Str(p, "RouteOrder").ToLowerInvariant(); var a = o.Split('-');
            Array.Sort(a, StringComparer.Ordinal);
            return a.Length == 3 && a[0] == "block" && a[1] == "direct" && a[2] == "proxy" ? o : DefOrder;
        }
        public static string Ds(object p, string d = "IPIfNonMatch") { var v = Str(p, "DomainStrategy"); return InDS(v) ? v : d; }
        /// <summary>выбор профиля (rpick): kind keep — правила JSON-сервера как есть, all — всё через сервер, prof — по профилю; mine — свой профиль</summary>
        public static D Pick(D inp, out string kind, out bool mine)
        {
            object cur = Get(inp, "cur"); if (!T(cur)) cur = "sub";
            var sub = Get(inp, "sub") as D;
            mine = false;
            if (!(cur is string && Builtin((string)cur)))
            {
                var my = AsList(Get(inp, "my"));
                if (my != null) foreach (var x in my) { var xd = x as D; if (xd != null && Eq(Get(xd, "id"), cur)) { kind = "prof"; mine = true; return xd; } }
                cur = "sub";
            }
            if ((string)cur == "all") { kind = "all"; return sub; }
            if ((string)cur == "blocked")
            {
                kind = "prof";
                if (T(sub)) { var p = new D(sub); p["GlobalProxy"] = "false"; return p; }
                return Blocked();
            }
            if (T(Get(inp, "json"))) { kind = "keep"; return sub; }
            if (T(sub)) { kind = "prof"; return sub; }
            kind = "all"; return null;
        }

        /// <summary>1.3.4: имена сайта поставщика: full:имя из DirectSites профиля подписки, равные узлу её ссылки или его родителю (near). Чужие имена профиль сюда не добавит</summary>
        public static void Near(string url, object prof, List<object> to)
        {
            Uri u; var ds = AsList(Get(prof as D, "DirectSites")); if (ds == null || !Uri.TryCreate(url ?? "", UriKind.Absolute, out u)) return;
            var h = "." + u.Host.ToLowerInvariant();
            foreach (var x in ds)
            {
                var s = x as string; if (s == null || !s.StartsWith("full:", StringComparison.Ordinal)) continue;
                s = s.Substring(5).ToLowerInvariant();
                if (s.Contains(".") && h.EndsWith("." + s, StringComparison.Ordinal) && !to.Contains(s)) to.Add(s);
            }
        }

        /// <summary>правила ядра (route). Вход: cur, my, sub (профиль подписки), json (сервер со своими правилами), json_rules (без inboundTag),
        /// json_ds, own {block,direct,proxy} (текст по строкам), ends (адреса входов), near (имена сайта поставщика, Near), tags {proxy: "o:x"|"b:x", direct, block, dns}, mid и apps (правила платформы).
        /// Ответ: rules, dns (null — оставить DNS сервера), domainStrategy</summary>
        public static D Route(D inp)
        {
            var tg = Get(inp, "tags") as D ?? new D();
            var proxy = Or(TS(Get(tg, "proxy")), "o:proxy");
            string direct = "o:" + Or(TS(Get(tg, "direct")), "direct"), block = "o:" + Or(TS(Get(tg, "block")), "block"), dnsout = Or(TS(Get(tg, "dns")), "dns-out");
            string kind; bool mine; var p = Pick(inp, out kind, out mine);
            bool json = T(Get(inp, "json"));
            var jr = new List<object>();
            if (json) { var l = AsList(Get(inp, "json_rules")); if (l != null) foreach (var r in l) if (r is D) jr.Add(r); }
            var res = new List<object>();
            var eh = new List<string>(); var el = AsList(Get(inp, "ends"));
            if (el != null) foreach (var h in el) { var s = Strip(PyStr(h)).Trim('[', ']'); if (s != "" && !eh.Contains(s)) eh.Add(s); }
            List<string> eip = new List<string>(), edom = new List<string>();
            foreach (var h in eh) if (IP4.IsMatch(h) || h.Contains(":")) eip.Add(h);
            foreach (var h in eh) if (!eip.Contains(h)) edom.Add("full:" + h.ToLowerInvariant());
            // 1.3.4: сайт поставщика — напрямую в любом режиме: нужен, когда сервер не отвечает
            var nr = new List<string>(); var nl = AsList(Get(inp, "near"));
            if (nl != null) foreach (var x in nl) { var s = x as string; if (string.IsNullOrEmpty(s)) continue; s = "full:" + s.ToLowerInvariant(); if (!nr.Contains(s)) nr.Add(s); }
            foreach (var s in nr) if (!edom.Contains(s)) edom.Add(s);
            if (edom.Count > 0) res.Add(Rule(direct, edom, null));
            if (eip.Count > 0) res.Add(Rule(direct, null, eip));
            AddDicts(res, Get(inp, "mid"));
            var own = Get(inp, "own") as D ?? new D();
            foreach (var kt in new[] { new[] { "block", block }, new[] { "direct", direct }, new[] { "proxy", proxy } })
            {
                var v = Get(own, kt[0]); var dom = new List<string>(); var ip = new List<string>();
                Split(T(v) ? PyStr(v) : "", dom, ip, null);
                if (dom.Count > 0) res.Add(Rule(kt[1], dom, null));
                if (ip.Count > 0) res.Add(Rule(kt[1], null, ip));
            }
            AddDicts(res, Get(inp, "apps"));
            var jdsIn = Get(inp, "json_ds") as string;
            if (kind == "keep")
            {
                res.AddRange(jr);
                return new D { { "rules", res }, { "dns", null }, { "domainStrategy", InDS(jdsIn) ? jdsIn : Ds(p) } };
            }
            foreach (D r in jr) if (Eq(Get(r, "outboundTag"), dnsout)) res.Add(r);
            res.AddRange(DnsIp(p, direct, proxy));
            if (kind == "all") { res.Add(Rule(direct, null, new[] { "geoip:private" })); var f = Rule(proxy, null, null); f["network"] = "tcp,udp"; res.Add(f); }
            else
            {
                foreach (var w in Order(p).Split('-'))
                {
                    string t = w == "block" ? block : w == "proxy" ? proxy : direct, k = w == "block" ? "Block" : w == "proxy" ? "Proxy" : "Direct";
                    var all = new List<object>();
                    var a = AsList(Get(p, k + "Sites")); if (a != null) foreach (var x in a) all.Add(x);
                    var b = AsList(Get(p, k + "Ip")); if (b != null) foreach (var x in b) all.Add(x);
                    var dom = new List<string>(); var ip = new List<string>(); Split(all, dom, ip, null);
                    if (dom.Count > 0) res.Add(Rule(t, dom, null));
                    if (ip.Count > 0) res.Add(Rule(t, null, ip));
                }
                res.Add(Rule(direct, null, new[] { "geoip:private" }));
                var f = Rule(Str(p, "GlobalProxy", "true").ToLowerInvariant() == "true" ? proxy : direct, null, null); f["network"] = "tcp,udp"; res.Add(f);
            }
            var jds = json && !mine && InDS(jdsIn) ? jdsIn : null;
            return new D { { "rules", res }, { "dns", json && !mine ? null : Dns(p, nr) }, { "domainStrategy", jds ?? Ds(p) } };
        }
        static D Rule(string t, IList<string> dom, IList<string> ip)
        {
            var r = new D { { "type", "field" } };
            if (dom != null && dom.Count > 0) r["domain"] = new List<object>(dom);
            if (ip != null && ip.Count > 0) r["ip"] = new List<object>(ip);
            r[t.StartsWith("b:", StringComparison.Ordinal) ? "balancerTag" : "outboundTag"] = t.Length > 2 ? t.Substring(2) : "";
            return r;
        }
        static void AddDicts(List<object> to, object src) { var l = AsList(src); if (l != null) foreach (var r in l) if (r is D) to.Add(r); }

        // ---------- перенос, импорт, экспорт, проверка ----------
        /// <summary>настройки 1.1.x -> route {cur, my}: mode sub/split/global; на Windows ещё ds, dnsRemote, dnsLocal («Расширенные»), sub — профиль подписки (rmigrate)</summary>
        public static D Migrate(D s)
        {
            var m = Get(s, "mode") as string;
            var cur = m == "split" ? "blocked" : m == "global" ? "all" : "sub";
            string ds = TS(Get(s, "ds")), rem = Strip(TS(Get(s, "dnsRemote"))), loc = Strip(TS(Get(s, "dnsLocal")));
            if (!InDS(ds) && rem == "" && loc == "") return new D { { "cur", cur }, { "my", new List<object>() } };
            var sub = Get(s, "sub") as D;
            D p;
            if (cur == "all") p = new D { { "GlobalProxy", "true" } };
            else p = T(sub) ? (D)Copy(sub) : Blocked();
            if (cur == "blocked") p["GlobalProxy"] = "false";
            p["id"] = "mine"; p["Name"] = "Мои настройки";
            if (InDS(ds)) p["DomainStrategy"] = ds;
            if (rem != "") { if (Doh(rem) != "") { p["RemoteDNSType"] = "DoH"; p["RemoteDNSDomain"] = rem; } else { p["RemoteDNSType"] = "DoU"; p["RemoteDNSIP"] = rem; } }
            if (loc != "") { if (Doh(loc) != "") { p["DomesticDNSType"] = "DoH"; p["DomesticDNSDomain"] = loc; } else { p["DomesticDNSType"] = "DoU"; p["DomesticDNSIP"] = loc; } }
            return new D { { "cur", "mine" }, { "my", new List<object> { p } } };
        }
        static readonly string[] STR = { "Name", "GlobalProxy", "RemoteDNSType", "RemoteDNSDomain", "RemoteDNSIP", "DomesticDNSType", "DomesticDNSDomain", "DomesticDNSIP",
            "RemoteDns", "DomesticDns", "Geoipurl", "Geositeurl", "LastUpdated", "DomainStrategy", "FakeDNS", "RouteOrder", "UseChunkFiles" };
        /// <summary>ссылка incy://routing/add|onadd/…, happ://…, ://routing/…, base64 или JSON -> профиль; иначе null и err "off" | "bad" | "big" (rimport)</summary>
        public static D Import(string text, out string err)
        {
            err = null;
            var t = Strip(text ?? "");
            if (CpLen(t) > 65536) { err = "big"; return null; }
            var m = LINK.Match(t);
            if (m.Success)
            {
                if (m.Groups[1].Value == "off") { err = "off"; return null; }
                t = Strip(m.Groups[2].Value);
            }
            if (!t.StartsWith("{", StringComparison.Ordinal))
            {
                var b = PyB64(t); if (b == null) { err = "bad"; return null; }
                try { t = new UTF8Encoding(false, true).GetString(b); } catch { err = "bad"; return null; }
            }
            object o;
            try { o = Parse(t); } catch { err = "bad"; return null; }
            var p = o as D; if (p == null) { err = "bad"; return null; }
            long n = 0;
            foreach (var k in Lists)
            {
                var v = Get(p, k);
                if (v == null) continue;
                var l = AsList(v); if (l == null) { err = "bad"; return null; }
                foreach (var x in l) if (!(x is string)) { err = "bad"; return null; }
                n += l.Count;
            }
            if (n > 5000) { err = "big"; return null; }
            foreach (var k in STR)
            {
                if (p.ContainsKey(k) && p[k] is bool) p[k] = (bool)p[k] ? "true" : "false";
                if (p.ContainsKey(k) && !(p[k] is string)) { err = "bad"; return null; }
            }
            if (p.ContainsKey("DnsHosts"))
            {
                var h = p["DnsHosts"] as D; if (h == null) { err = "bad"; return null; }
                foreach (var v in h.Values) if (!(v is string)) { err = "bad"; return null; }
            }
            foreach (var k in new[] { "Geoipurl", "Geositeurl" }) if (p.ContainsKey(k) && Doh((string)p[k]) == "") p[k] = "";
            if (p.ContainsKey("DomainStrategy") && !InDS((string)p["DomainStrategy"])) p.Remove("DomainStrategy");
            if (p.ContainsKey("RouteOrder") && Order(p) != ((string)p["RouteOrder"]).ToLowerInvariant()) p.Remove("RouteOrder");
            p.Remove("id");
            p["Name"] = CpLeft(Or(Str(p, "Name"), "Профиль"), 40);
            return p;
        }
        /// <summary>«Скопировать ссылку»: incy://routing/add/base64 (без id)</summary>
        public static string Export(D p)
        {
            var q = new D(); foreach (var kv in p) if (kv.Key != "id") q[kv.Key] = kv.Value;
            return "incy://routing/add/" + Convert.ToBase64String(Encoding.UTF8.GetBytes(ToJson(q, false)));
        }
        public static readonly Dictionary<string, string> RERR = new Dictionary<string, string> {
            { "off", "это ссылка «выключить маршрутизацию», а не профиль" }, { "bad", "не похоже на профиль маршрутизации" }, { "big", "профиль слишком большой" } };
        /// <summary>текст ошибки импорта по коду</summary>
        public static string Err(string code) { string v; return code != null && RERR.TryGetValue(code, out v) ? v : code; }
        /// <summary>route с экрана -> проверенный {cur, my}; иначе null и err (текст): свои профили проверяются как при импорте, не больше 20 (rcheck)</summary>
        public static D Check(D r, out string err)
        {
            err = null;
            var my = AsList(Get(r, "my")) ?? new object[0];
            if (my.Count > 20) { err = "не больше 20 своих профилей"; return null; }
            var res = new List<object>();
            foreach (var x0 in my)
            {
                var x = x0 as D; var id = x != null ? Get(x, "id") : null;
                if (x == null || !ID.IsMatch(TS(id)) || (id is string && Builtin((string)id))) { err = "профиль без номера"; return null; }
                string e; var pr = Import(ToJson(x, true), out e);
                if (e != null) { var nm = Get(x, "Name"); err = "«" + PyStr(T(nm) ? nm : id) + "»: " + Err(e); return null; }
                pr["id"] = id; res.Add(pr);
            }
            var c0 = Get(r, "cur"); var cur = T(c0) ? PyStr(c0) : "sub";
            if (!Builtin(cur))
            {
                bool f = false; foreach (D x in res) if (Eq(x["id"], cur)) f = true;
                if (!f) cur = "sub";
            }
            return new D { { "cur", cur }, { "my", res } };
        }

        // ---------- вырезание из журнала для «Скопировать» и «Поделиться»: порядок важен, тот же в эталоне и Routing.java ----------
        static readonly Regex[] MaskRx = {
            new Regex(@"(?:vless|vmess|trojan|ssr?|hy2|hysteria2?|tuic|wireguard|wg|incy|happ|https?|sub)://[^ \t\r\n""'<>]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            new Regex(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"),
            new Regex(@"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
            new Regex(@"(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![0-9A-Za-z:])|(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?(?![0-9A-Za-z:])"),
            new Regex(@"(?<![0-9.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9.])"),
            new Regex(@"(?<![A-Za-z0-9_+=-])(?=[A-Za-z0-9_+=-]*[0-9])(?=[A-Za-z0-9_+=-]*[A-Za-z])[A-Za-z0-9_+=-]{16,}(?![A-Za-z0-9_+=-])"),
        };
        static readonly string[] MaskRep = { "[ссылка]", "[почта]", "[ключ]", "[адрес]", "[адрес]", "[ключ]" };
        static readonly string[] Keep = { "127.0.0.1", "0.0.0.0", "::1", "::" };
        /// <summary>ссылки, почта, ключи, адреса и имена наших серверов (hosts: адреса входов и хосты подписок) -> [метки] (rmask)</summary>
        public static string Mask(string text, IEnumerable<string> hosts)
        {
            var s = text ?? "";
            var hs = new List<string>();
            if (hosts != null)
                foreach (var h0 in hosts)
                {
                    var h = Strip(h0 ?? "").Trim('[', ']');
                    if (CpLen(h) > 3 && !IsIp(h) && !hs.Contains(h.ToLowerInvariant())) hs.Add(h.ToLowerInvariant());
                }
            hs.Sort((a, b) => CpLen(a) != CpLen(b) ? CpLen(b).CompareTo(CpLen(a)) : string.CompareOrdinal(a, b));
            foreach (var h in hs) s = Regex.Replace(s, Regex.Escape(h), "[сервер]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            for (int i = 0; i < MaskRx.Length; i++)
            {
                var rep = MaskRep[i];
                s = MaskRx[i].Replace(s, mm => Array.IndexOf(Keep, mm.Value) >= 0 ? mm.Value : rep);
            }
            return s;
        }

        // ---------- мелочи с поведением Python ----------
        public static object Get(D d, string k) { object v; return d != null && k != null && d.TryGetValue(k, out v) ? v : null; }
        static object Get(object d, string k) { return Get(d as D, k); }
        /// <summary>список JSON (object[], ArrayList, List) или null</summary>
        public static IList AsList(object o) { return o is string ? null : o as IList; }
        /// <summary>истинность как в Python: null, false, 0, "", пустые списки и словари — ложь</summary>
        public static bool T(object v)
        {
            if (v == null) return false;
            if (v is bool) return (bool)v;
            var s = v as string; if (s != null) return s.Length > 0;
            var c = v as ICollection; if (c != null) return c.Count > 0;
            if (IsNum(v)) { try { return Convert.ToDouble(v, CultureInfo.InvariantCulture) != 0; } catch { return true; } }
            return true;
        }
        static string TS(object v) { return T(v) ? PyStr(v) : ""; }
        static string Or(string a, string b) { return a != "" ? a : b; }
        static bool IsNum(object v) { return v is int || v is long || v is double || v is decimal || v is float || v is short || v is byte || v is uint || v is ulong || v is sbyte || v is ushort; }
        /// <summary>str() Python для значений JSON</summary>
        public static string PyStr(object v)
        {
            if (v == null) return "None";
            var s = v as string; if (s != null) return s;
            if (v is bool) return (bool)v ? "True" : "False";
            if (v is double || v is float) return PyFloat(Convert.ToDouble(v, CultureInfo.InvariantCulture));
            if (v is decimal) { var m = (decimal)v; return m == decimal.Truncate(m) && m.ToString(CultureInfo.InvariantCulture).IndexOf('.') >= 0 ? PyFloat((double)m) : m.ToString(CultureInfo.InvariantCulture); }
            if (IsNum(v)) return Convert.ToString(v, CultureInfo.InvariantCulture);
            return ToJson(v, true);
        }
        static string PyFloat(double d)
        {
            if (double.IsNaN(d)) return "nan"; if (double.IsPositiveInfinity(d)) return "inf"; if (double.IsNegativeInfinity(d)) return "-inf";
            if (d == Math.Floor(d) && Math.Abs(d) < 1e16) return d.ToString("F0", CultureInfo.InvariantCulture) + ".0";
            return d.ToString("R", CultureInfo.InvariantCulture).Replace("E", "e");
        }
        static bool Ws(char c)
        {
            return c == ' ' || (c >= '\t' && c <= '\r') || (c >= '\x1c' && c <= '\x1f') || c == '\x85' || c == '\xa0' || c == '\u1680' || (c >= '\u2000' && c <= '\u200a')
                || c == '\u2028' || c == '\u2029' || c == '\u202f' || c == '\u205f' || c == '\u3000';
        }
        /// <summary>str.strip() Python</summary>
        public static string Strip(string s)
        {
            if (s == null) return "";
            int a = 0, b = s.Length; while (a < b && Ws(s[a])) a++; while (b > a && Ws(s[b - 1])) b--;
            return s.Substring(a, b - a);
        }
        static bool NonAscii(string s) { foreach (var c in s) if (c > 127) return true; return false; }
        /// <summary>длина в кодовых точках, как len() Python</summary>
        public static int CpLen(string s) { int n = 0; for (int i = 0; i < s.Length; i++) { if (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) i++; n++; } return n; }
        static string CpLeft(string s, int n)
        {
            int i = 0; for (int k = 0; k < n && i < s.Length; k++) i += char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]) ? 2 : 1;
            return s.Substring(0, i);
        }
        static int B64v(char c)
        {
            if (c >= 'A' && c <= 'Z') return c - 'A'; if (c >= 'a' && c <= 'z') return c - 'a' + 26; if (c >= '0' && c <= '9') return c - '0' + 52;
            return c == '+' ? 62 : c == '/' ? 63 : -1;
        }
        /// <summary>b64() эталона: url-safe и без «=» тоже; посторонние знаки пропускаются, как base64.b64decode без validate; null — ошибка</summary>
        public static byte[] PyB64(string s0)
        {
            var s = Strip(s0).Replace('-', '+').Replace('_', '/').Replace("\r", "").Replace("\n", "");
            if (NonAscii(s)) return null;
            s += new string('=', (4 - s.Length % 4) % 4);
            var o = new List<byte>(); int quad = 0, left = 0, pads = 0;
            foreach (var c in s)
            {
                if (c == '=') { if (quad >= 2 && quad + ++pads >= 4) return o.ToArray(); continue; }
                int v = B64v(c); if (v < 0) continue;
                pads = 0;
                switch (quad)
                {
                    case 0: quad = 1; left = v; break;
                    case 1: quad = 2; o.Add((byte)((left << 2) | (v >> 4))); left = v & 0x0f; break;
                    case 2: quad = 3; o.Add((byte)((left << 4) | (v >> 2))); left = v & 0x03; break;
                    default: quad = 0; o.Add((byte)((left << 6) | v)); left = 0; break;
                }
            }
            return quad != 0 ? null : o.ToArray();
        }

        // ---------- JSON: строгий разбор (как json.loads), запись (как json.dumps с ensure_ascii=False), глубокое сравнение и копия ----------
        /// <summary>JSON -> D, List&lt;object&gt;, string, long/decimal/double, bool, null; ошибка — FormatException</summary>
        public static object Parse(string s)
        {
            int i = 0; Sp(s, ref i); var v = Val(s, ref i, 0); Sp(s, ref i);
            if (i != s.Length) throw new FormatException("лишнее после JSON");
            return v;
        }
        static void Sp(string s, ref int i) { while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++; }
        static char At(string s, int i) { if (i >= s.Length) throw new FormatException("JSON оборван"); return s[i]; }
        static bool Lit(string s, ref int i, string w) { if (string.CompareOrdinal(s, i, w, 0, w.Length) == 0) { i += w.Length; return true; } return false; }
        static object Val(string s, ref int i, int depth)
        {
            if (depth > 900) throw new FormatException("слишком глубоко");
            char c = At(s, i);
            if (c == '{')
            {
                i++; var d = new D(); Sp(s, ref i);
                if (At(s, i) == '}') { i++; return d; }
                while (true)
                {
                    Sp(s, ref i); if (At(s, i) != '"') throw new FormatException("ждали имя");
                    var k = Strg(s, ref i); Sp(s, ref i);
                    if (At(s, i) != ':') throw new FormatException("ждали «:»");
                    i++; Sp(s, ref i); d[k] = Val(s, ref i, depth + 1); Sp(s, ref i);
                    c = At(s, i); i++;
                    if (c == ',') continue; if (c == '}') return d;
                    throw new FormatException("ждали «,» или «}»");
                }
            }
            if (c == '[')
            {
                i++; var l = new List<object>(); Sp(s, ref i);
                if (At(s, i) == ']') { i++; return l; }
                while (true)
                {
                    Sp(s, ref i); l.Add(Val(s, ref i, depth + 1)); Sp(s, ref i);
                    c = At(s, i); i++;
                    if (c == ',') continue; if (c == ']') return l;
                    throw new FormatException("ждали «,» или «]»");
                }
            }
            if (c == '"') return Strg(s, ref i);
            if (Lit(s, ref i, "true")) return true;
            if (Lit(s, ref i, "false")) return false;
            if (Lit(s, ref i, "null")) return null;
            if (Lit(s, ref i, "NaN")) return double.NaN;
            if (Lit(s, ref i, "Infinity")) return double.PositiveInfinity;
            if (Lit(s, ref i, "-Infinity")) return double.NegativeInfinity;
            int a = i;
            if (i < s.Length && s[i] == '-') i++;
            if (i < s.Length && s[i] == '0') i++;
            else if (i < s.Length && s[i] >= '1' && s[i] <= '9') { while (i < s.Length && s[i] >= '0' && s[i] <= '9') i++; }
            else throw new FormatException("не JSON");
            bool fl = false;
            if (i + 1 < s.Length && s[i] == '.' && s[i + 1] >= '0' && s[i + 1] <= '9') { fl = true; i++; while (i < s.Length && s[i] >= '0' && s[i] <= '9') i++; }
            if (i < s.Length && (s[i] == 'e' || s[i] == 'E'))
            {
                int j = i + 1; if (j < s.Length && (s[j] == '+' || s[j] == '-')) j++;
                if (j < s.Length && s[j] >= '0' && s[j] <= '9') { fl = true; i = j; while (i < s.Length && s[i] >= '0' && s[i] <= '9') i++; }
            }
            var num = s.Substring(a, i - a);
            if (!fl)
            {
                long lv; if (long.TryParse(num, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out lv)) return lv;
                decimal dv; if (decimal.TryParse(num, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out dv)) return dv;
            }
            try { return double.Parse(num, NumberStyles.Float, CultureInfo.InvariantCulture); }
            catch (OverflowException) { return num.StartsWith("-") ? double.NegativeInfinity : double.PositiveInfinity; }
        }
        static string Strg(string s, ref int i)
        {
            i++; var b = new StringBuilder();
            while (true)
            {
                char c = At(s, i++);
                if (c == '"') return b.ToString();
                if (c < ' ') throw new FormatException("управляющий знак в строке");
                if (c != '\\') { b.Append(c); continue; }
                c = At(s, i++);
                switch (c)
                {
                    case '"': b.Append('"'); break; case '\\': b.Append('\\'); break; case '/': b.Append('/'); break;
                    case 'b': b.Append('\b'); break; case 'f': b.Append('\f'); break; case 'n': b.Append('\n'); break; case 'r': b.Append('\r'); break; case 't': b.Append('\t'); break;
                    case 'u':
                        if (i + 4 > s.Length) throw new FormatException("\\u оборван");
                        int u; if (!int.TryParse(s.Substring(i, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out u) || s.Substring(i, 4).IndexOfAny(new[] { '+', '-', ' ' }) >= 0) throw new FormatException("\\u неверный");
                        b.Append((char)u); i += 4; break;
                    default: throw new FormatException("неверное \\");
                }
            }
        }
        /// <summary>JSON-текст; spaced — разделители «, » и «: », как json.dumps по умолчанию; иначе без пробелов</summary>
        public static string ToJson(object v, bool spaced)
        {
            var b = new StringBuilder(); W(b, v, spaced ? ", " : ",", spaced ? ": " : ":", 0); return b.ToString();
        }
        static void W(StringBuilder b, object v, string cm, string cl, int depth)
        {
            if (depth > 900) throw new FormatException("слишком глубоко");
            if (v == null) { b.Append("null"); return; }
            var s = v as string; if (s != null) { Q(b, s); return; }
            if (v is bool) { b.Append((bool)v ? "true" : "false"); return; }
            if (v is double || v is float)
            {
                var d = Convert.ToDouble(v, CultureInfo.InvariantCulture);
                b.Append(double.IsNaN(d) ? "NaN" : double.IsPositiveInfinity(d) ? "Infinity" : double.IsNegativeInfinity(d) ? "-Infinity" : PyFloat(d)); return;
            }
            if (IsNum(v)) { b.Append(Convert.ToString(v, CultureInfo.InvariantCulture)); return; }
            var dd = v as IDictionary;
            if (dd != null)
            {
                b.Append('{'); bool first = true;
                foreach (DictionaryEntry kv in dd) { if (!first) b.Append(cm); first = false; Q(b, Convert.ToString(kv.Key, CultureInfo.InvariantCulture)); b.Append(cl); W(b, kv.Value, cm, cl, depth + 1); }
                b.Append('}'); return;
            }
            var l = v as IEnumerable;
            if (l != null)
            {
                b.Append('['); bool first = true;
                foreach (var x in l) { if (!first) b.Append(cm); first = false; W(b, x, cm, cl, depth + 1); }
                b.Append(']'); return;
            }
            Q(b, Convert.ToString(v, CultureInfo.InvariantCulture));
        }
        static void Q(StringBuilder b, string s)
        {
            b.Append('"');
            foreach (var c in s)
            {
                switch (c)
                {
                    case '"': b.Append("\\\""); break; case '\\': b.Append("\\\\"); break; case '\n': b.Append("\\n"); break; case '\r': b.Append("\\r"); break;
                    case '\t': b.Append("\\t"); break; case '\b': b.Append("\\b"); break; case '\f': b.Append("\\f"); break;
                    default: if (c < ' ') b.Append("\\u").Append(((int)c).ToString("x4")); else b.Append(c); break;
                }
            }
            b.Append('"');
        }
        /// <summary>сравнение по смыслу JSON: порядок ключей не важен, порядок списков важен, числа — по значению</summary>
        public static bool Eq(object a, object b)
        {
            if (a == null || b == null) return a == null && b == null;
            if (a is string || b is string) return a is string && b is string && string.Equals((string)a, (string)b, StringComparison.Ordinal);
            if (a is bool || b is bool) return a is bool && b is bool && (bool)a == (bool)b;
            if (IsNum(a) || IsNum(b))
            {
                if (!(IsNum(a) && IsNum(b))) return false;
                try { return Convert.ToDecimal(a, CultureInfo.InvariantCulture) == Convert.ToDecimal(b, CultureInfo.InvariantCulture); }
                catch { return Convert.ToDouble(a, CultureInfo.InvariantCulture).Equals(Convert.ToDouble(b, CultureInfo.InvariantCulture)); }
            }
            var da = a as IDictionary; var db = b as IDictionary;
            if (da != null || db != null)
            {
                if (da == null || db == null || da.Count != db.Count) return false;
                foreach (DictionaryEntry kv in da) if (!db.Contains(kv.Key) || !Eq(kv.Value, db[kv.Key])) return false;
                return true;
            }
            var la = AsList(a); var lb = AsList(b);
            if (la != null && lb != null)
            {
                if (la.Count != lb.Count) return false;
                for (int i = 0; i < la.Count; i++) if (!Eq(la[i], lb[i])) return false;
                return true;
            }
            return a.Equals(b);
        }
        /// <summary>глубокая копия значения JSON (словари — D, списки — List)</summary>
        public static object Copy(object v)
        {
            var d = v as IDictionary;
            if (d != null) { var r = new D(); foreach (DictionaryEntry kv in d) r[Convert.ToString(kv.Key, CultureInfo.InvariantCulture)] = Copy(kv.Value); return r; }
            var l = AsList(v);
            if (l != null) { var r = new List<object>(); foreach (var x in l) r.Add(Copy(x)); return r; }
            return v;
        }
    }
}
