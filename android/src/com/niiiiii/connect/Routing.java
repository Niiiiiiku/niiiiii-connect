package com.niiiiii.connect;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Маршрутизация 1.2.0 — точный перенос раздела «маршрутизация 1.2.0» из apps/desktop/niiiiii_connect.py (эталон).
 *  Общая с Routing.cs (Windows): одинаковый вход даёт одинаковый ответ, сверяется примерами tests/routing/*.json (tests/routing/RunJava.java).
 *  Профиль — в формате INCY/Happ (docs.incy.cc/en/routing), плюс наши поля id и RouteOrder. Без файлов, сети и классов Android
 *  (только org.json), чтобы проверка шла в dalvikvm. JSON профилей читается и пишется как в Python (pyLoads/pyDumps). */
public final class Routing {
    private Routing() { }

    static final String R_ORDER = "block-proxy-direct";
    static final String[] R_DS = {"AsIs", "IPIfNonMatch", "IPOnDemand"};
    static final String[] R_LISTS = {"DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp"};
    static final String[] R_RU = {"geosite:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai"};
    static final int R_MAX_LINES = 2000;
    // UNIX_LINES: «.», «^» и «$» как в Python (перевод строки — только \n)
    static final int U = Pattern.UNIX_LINES;
    static final Pattern R_IP4 = Pattern.compile("^[0-9]{1,3}(\\.[0-9]{1,3}){3}(/[0-9]{1,2})?$", U);
    static final Pattern R_IP6 = Pattern.compile("^[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}(/[0-9]{1,3})?$", U);
    static final Pattern R_PFX = Pattern.compile("^(geosite|domain|full|regexp|keyword|ext):.+$", U);
    static final Pattern R_HOST = Pattern.compile("^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$", U);
    static final Pattern R_SCHEME = Pattern.compile("^[A-Za-z]+://", U);
    static final Pattern R_PORT = Pattern.compile(":[0-9]+$", U);
    static final Pattern R_RHOST = Pattern.compile("^[A-Za-z0-9+.-]+://\\[?([^/\\]:?#]+)", U);
    static final Pattern R_LINK = Pattern.compile("^(?:[A-Za-z]*:)?//routing/(add|onadd|off)/?(.*)$", U | Pattern.DOTALL);
    static final Pattern R_ID = Pattern.compile("[A-Za-z0-9_-]{1,16}", U);
    static final String[] R_STR = {"Name", "GlobalProxy", "RemoteDNSType", "RemoteDNSDomain", "RemoteDNSIP", "DomesticDNSType", "DomesticDNSDomain", "DomesticDNSIP",
            "RemoteDns", "DomesticDns", "Geoipurl", "Geositeurl", "LastUpdated", "DomainStrategy", "FakeDNS", "RouteOrder", "UseChunkFiles"};
    public static final Map<String, String> RERR = new LinkedHashMap<>();
    static {
        RERR.put("off", "это ссылка «выключить маршрутизацию», а не профиль");
        RERR.put("bad", "не похоже на профиль маршрутизации");
        RERR.put("big", "профиль слишком большой");
    }

    /** ответ rimport и rcheck: значение или код/текст ошибки */
    public static final class Res {
        public final JSONObject v; public final String err;
        Res(JSONObject v, String err) { this.v = v; this.err = err; }
    }

    static JSONObject blocked() {
        try { return new JSONObject().put("Name", "Заблокированное").put("GlobalProxy", "false").put("ProxySites", arr("geosite:ru-blocked")).put("ProxyIp", arr("geoip:ru-blocked")); }
        catch (JSONException e) { throw new IllegalStateException(e); }
    }

    // ---------- как в Python ----------
    static boolean isNull(Object o) { return o == null || o == JSONObject.NULL; }
    /** истинность значения по правилам Python */
    static boolean truthy(Object o) {
        if (isNull(o)) return false;
        if (o instanceof Boolean) return (Boolean) o;
        if (o instanceof String) return !((String) o).isEmpty();
        if (o instanceof Number) return ((Number) o).doubleValue() != 0;
        if (o instanceof JSONArray) return ((JSONArray) o).length() > 0;
        if (o instanceof JSONObject) return ((JSONObject) o).length() > 0;
        return true;
    }
    /** str() Python для простых значений JSON */
    static String pyStr(Object o) {
        if (isNull(o)) return "None";
        if (o instanceof Boolean) return (Boolean) o ? "True" : "False";
        if (o instanceof Double || o instanceof Float) return pyFloat(((Number) o).doubleValue());
        return String.valueOf(o);
    }
    static boolean pySpace(char c) { return Character.isWhitespace(c) || Character.isSpaceChar(c) || c == '\u0085'; }
    /** str.strip() Python: пробелы по str.isspace (с неразрывным пробелом) */
    static String strip(String s) {
        int a = 0, b = s.length();
        while (a < b && pySpace(s.charAt(a))) a++;
        while (b > a && pySpace(s.charAt(b - 1))) b--;
        return s.substring(a, b);
    }
    /** str.strip(chars) */
    static String strip(String s, String chars) {
        int a = 0, b = s.length();
        while (a < b && chars.indexOf(s.charAt(a)) >= 0) a++;
        while (b > a && chars.indexOf(s.charAt(b - 1)) >= 0) b--;
        return s.substring(a, b);
    }
    static String lower(String s) { return s.toLowerCase(Locale.ROOT); }
    static boolean m(Pattern p, String s) { return p.matcher(s).find(); }       // re.match: у шаблонов «^» в начале
    static boolean nonAscii(String s) { for (int i = 0; i < s.length(); i++) if (s.charAt(i) > 127) return true; return false; }
    static int cps(String s) { return s.codePointCount(0, s.length()); }
    static boolean inDs(Object v) { if (!(v instanceof String)) return false; for (String x : R_DS) if (x.equals(v)) return true; return false; }
    static JSONArray arr(String... a) { JSONArray j = new JSONArray(); for (String x : a) j.put(x); return j; }
    static JSONArray arr(List<String> a) { JSONArray j = new JSONArray(); for (String x : a) j.put(x); return j; }
    static JSONObject obj(JSONObject o) { return o == null ? new JSONObject() : o; }
    static JSONObject copy(JSONObject o) {
        JSONObject r = new JSONObject();
        try { for (Iterator<String> it = o.keys(); it.hasNext(); ) { String k = it.next(); r.put(k, o.opt(k)); } } catch (JSONException e) { throw new IllegalStateException(e); }
        return r;
    }
    /** равенство значений JSON как == у dict/list в Python (порядок ключей не важен) */
    public static boolean same(Object a, Object b) {
        if (isNull(a) || isNull(b)) return isNull(a) && isNull(b);
        if (a instanceof Number && b instanceof Number) return ((Number) a).doubleValue() == ((Number) b).doubleValue();
        if (a instanceof JSONObject && b instanceof JSONObject) {
            JSONObject x = (JSONObject) a, y = (JSONObject) b;
            if (x.length() != y.length()) return false;
            for (Iterator<String> it = x.keys(); it.hasNext(); ) { String k = it.next(); if (!y.has(k) || !same(x.opt(k), y.opt(k))) return false; }
            return true;
        }
        if (a instanceof JSONArray && b instanceof JSONArray) {
            JSONArray x = (JSONArray) a, y = (JSONArray) b;
            if (x.length() != y.length()) return false;
            for (int i = 0; i < x.length(); i++) if (!same(x.opt(i), y.opt(i))) return false;
            return true;
        }
        return a.equals(b);
    }
    static JSONObject deepCopy(JSONObject o) {
        try { return (JSONObject) pyLoads(pyDumps(o, true)); } catch (Exception e) { throw new IllegalStateException(e); }
    }

    static JSONObject rule(String t, List<String> dom, List<String> ip) {
        try {
            JSONObject r = new JSONObject().put("type", "field");
            if (dom != null && !dom.isEmpty()) r.put("domain", arr(dom));
            if (ip != null && !ip.isEmpty()) r.put("ip", arr(ip));
            r.put(t.startsWith("b:") ? "balancerTag" : "outboundTag", t.substring(2));
            return r;
        } catch (JSONException e) { throw new IllegalStateException(e); }
    }

    // ---------- строки списков ----------
    /** строка списка -> {"dom"|"ip", значение}, null — пустая или комментарий, {"bad", x} — не понята */
    static String[] rline(Object o) {
        String x = strip(o instanceof String ? (String) o : pyStr(o));
        if (x.isEmpty() || x.startsWith("#")) return null;
        if (x.startsWith("geoip:")) return x.length() > 6 ? new String[]{"ip", x} : new String[]{"bad", x};
        if (m(R_PFX, x)) return new String[]{"dom", x};
        if (m(R_IP4, x) || m(R_IP6, x)) return new String[]{"ip", x};
        String h = R_SCHEME.matcher(x).replaceFirst("");
        for (int i = 0; i < h.length(); i++) { char c = h.charAt(i); if (c == '/' || c == '?' || c == '#') { h = h.substring(0, i); break; } }
        h = lower(R_PORT.matcher(h).replaceFirst(""));
        if (h.startsWith("*.")) h = h.substring(2);
        h = strip(h, ".");
        if (m(R_IP4, h)) return new String[]{"ip", h};
        if (nonAscii(h)) {
            try {
                StringBuilder b = new StringBuilder(); String[] ls = h.split("\\.", -1);
                for (int i = 0; i < ls.length; i++) { if (i > 0) b.append('.'); b.append(nonAscii(ls[i]) ? java.net.IDN.toASCII(ls[i]) : ls[i]); }
                h = b.toString();
            } catch (IllegalArgumentException e) { return new String[]{"bad", x}; }
        }
        return m(R_HOST, h) ? new String[]{"dom", "domain:" + h} : new String[]{"bad", x};
    }

    /** список строк или текст -> [домены, адреса, номера непонятых строк с 1]; не больше R_MAX_LINES значащих */
    @SuppressWarnings("unchecked")
    static List<Object>[] rsplit(Object lines) {
        List<Object> in = new ArrayList<>();
        if (lines instanceof String) { for (String x : ((String) lines).split("\n", -1)) in.add(x); }
        else if (lines instanceof JSONArray) { JSONArray a = (JSONArray) lines; for (int i = 0; i < a.length(); i++) in.add(a.opt(i)); }
        else if (lines instanceof List) in.addAll((List<Object>) lines);
        List<Object> dom = new ArrayList<>(), ip = new ArrayList<>(), bad = new ArrayList<>(); int n = 0;
        for (int i = 0; i < in.size(); i++) {
            String[] r = rline(in.get(i));
            if (r == null) continue;
            n++;
            if (n > R_MAX_LINES) break;
            if (r[0].equals("bad")) bad.add(i + 1);
            else { List<Object> l = r[0].equals("dom") ? dom : ip; if (!l.contains(r[1])) l.add(r[1]); }
        }
        return new List[]{dom, ip, bad};
    }
    @SuppressWarnings({"unchecked", "rawtypes"})
    static List<String> ls(List<Object> l) { return (List) l; }

    // ---------- поля профиля ----------
    static String rstr(JSONObject p, String k) { return rstr(p, k, ""); }
    static String rstr(JSONObject p, String k, String d) {
        Object v = p == null ? null : p.opt(k);
        if (v instanceof Boolean) return (Boolean) v ? "true" : "false";
        if (v instanceof String && !strip((String) v).isEmpty()) return strip((String) v);
        return d;
    }
    static boolean risip(String s) { return (m(R_IP4, s) || m(R_IP6, s)) && !s.contains("/"); }
    static String rdoh(String u) { return lower(u).startsWith("https://") ? u : ""; }
    static String or(String a, String b) { return a.isEmpty() ? b : a; }

    /** DNS ядра из профиля: местный (DoU/DoH) для российских имён и сайта поставщика (near), остальное — через сервер */
    static JSONObject rdns(JSONObject p) { return rdns(p, new ArrayList<>()); }
    static JSONObject rdns(JSONObject p, List<String> near) {
        try {
            String loc = lower(rstr(p, "DomesticDNSType")).equals("doh") ? rdoh(rstr(p, "DomesticDNSDomain")) : "";
            loc = or(or(or(loc, rstr(p, "DomesticDNSIP")), rstr(p, "DomesticDns")), "77.88.8.8");
            String rem;
            if (lower(rstr(p, "RemoteDNSType")).equals("dou")) rem = or(rstr(p, "RemoteDNSIP"), "1.1.1.1");
            else rem = or(or(rdoh(rstr(p, "RemoteDNSDomain")), rstr(p, "RemoteDns")), "https://1.1.1.1/dns-query");
            JSONArray ru = arr(R_RU); for (String x : near) ru.put(x);
            JSONObject d = new JSONObject().put("servers", new JSONArray().put(new JSONObject().put("address", loc).put("domains", ru).put("skipFallback", true)).put(rem))
                    .put("queryStrategy", "UseIPv4");
            Object h = p == null ? null : p.opt("DnsHosts");
            if (h instanceof JSONObject) {
                JSONObject o = (JSONObject) h, r = new JSONObject();
                for (Iterator<String> it = o.keys(); it.hasNext(); ) { String k = it.next(); Object v = o.opt(k); if (v instanceof String && !strip((String) v).isEmpty()) r.put(k, v); }
                if (r.length() > 0) d.put("hosts", r);
            }
            return d;
        } catch (JSONException e) { throw new IllegalStateException(e); }
    }

    static String rhost(String u) {
        Matcher x = R_RHOST.matcher(u);
        return x.find() && !risip(x.group(1)) ? lower(x.group(1)) : "";
    }

    /** правила для самих DNS-серверов: местный напрямую, остальные через сервер */
    static List<JSONObject> rdnsip(JSONObject p, String direct, String proxy) {
        JSONObject d = rdns(p); JSONArray sv = d.optJSONArray("servers");
        String loc = sv.optJSONObject(0).optString("address"), rem = sv.optString(1);
        List<String> dip = new ArrayList<>(); dip.add("77.88.8.8"); dip.add("77.88.8.1");
        if (risip(loc) && !dip.contains(loc)) dip.add(0, loc);
        LinkedHashSet<String> pip = new LinkedHashSet<>();
        List<String> cand = new ArrayList<>(); if (risip(rem)) cand.add(rem);
        for (String x : new String[]{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"}) cand.add(x);
        for (String x : cand) if (!dip.contains(x)) pip.add(x);
        List<JSONObject> out = new ArrayList<>();
        if (!rhost(loc).isEmpty()) out.add(rule(direct, one("full:" + rhost(loc)), null));
        out.add(rule(direct, null, dip));
        if (!rhost(rem).isEmpty()) out.add(rule(proxy, one("full:" + rhost(rem)), null));
        out.add(rule(proxy, null, new ArrayList<>(pip)));
        return out;
    }
    static List<String> one(String s) { List<String> l = new ArrayList<>(); l.add(s); return l; }

    static String rorder(JSONObject p) {
        String o = lower(rstr(p, "RouteOrder"));
        String[] w = o.split("-", -1); java.util.Arrays.sort(w);
        return java.util.Arrays.equals(w, new String[]{"block", "direct", "proxy"}) ? o : R_ORDER;
    }
    static String rds(JSONObject p) { return rds(p, "IPIfNonMatch"); }
    static String rds(JSONObject p, String d) { String v = rstr(p, "DomainStrategy"); return inDs(v) ? v : d; }

    /** {вид, профиль, свой}: вид keep — правила JSON-сервера как есть, all — всё через сервер, prof — по профилю */
    static Object[] rpick(JSONObject inp) {
        Object co = inp.opt("cur"); String cur = truthy(co) && co instanceof String ? (String) co : "sub";
        JSONObject sub = inp.opt("sub") instanceof JSONObject ? (JSONObject) inp.opt("sub") : null;
        if (!cur.equals("sub") && !cur.equals("blocked") && !cur.equals("all")) {
            Object my = inp.opt("my");
            if (truthy(my) && my instanceof JSONArray) {
                JSONArray a = (JSONArray) my;
                for (int i = 0; i < a.length(); i++) { JSONObject x = a.optJSONObject(i); if (x != null && cur.equals(x.opt("id"))) return new Object[]{"prof", x, true}; }
            }
            cur = "sub";
        }
        try {
            if (cur.equals("all")) return new Object[]{"all", sub, false};
            if (cur.equals("blocked")) return new Object[]{"prof", sub != null ? copy(sub).put("GlobalProxy", "false") : blocked(), false};
        } catch (JSONException e) { throw new IllegalStateException(e); }
        if (truthy(inp.opt("json"))) return new Object[]{"keep", sub, false};
        return sub != null ? new Object[]{"prof", sub, false} : new Object[]{"all", null, false};
    }
    /** профиль, по которому идут правила (для адресов баз) */
    public static JSONObject pickProfile(JSONObject inp) { return (JSONObject) rpick(inp)[1]; }

    static List<JSONObject> dicts(Object o) {
        List<JSONObject> r = new ArrayList<>();
        if (truthy(o) && o instanceof JSONArray) { JSONArray a = (JSONArray) o; for (int i = 0; i < a.length(); i++) if (a.opt(i) instanceof JSONObject) r.add((JSONObject) a.opt(i)); }
        return r;
    }
    static String tagOr(JSONObject tg, String k, String d) { Object v = tg.opt(k); return truthy(v) ? String.valueOf(v) : d; }

    /** 1.3.4: имена сайта поставщика: full:имя из DirectSites профиля подписки, равные узлу её ссылки или его родителю. Чужие имена профиль сюда не добавит */
    public static void near(String url, JSONObject prof, List<String> to) {
        Object ds = prof == null ? null : prof.opt("DirectSites"); String h;
        try { h = java.net.URI.create(url == null ? "" : url).getHost(); } catch (IllegalArgumentException e) { return; }
        if (h == null || !(ds instanceof JSONArray)) return;
        h = "." + lower(h);
        for (int i = 0; i < ((JSONArray) ds).length(); i++) {
            Object x = ((JSONArray) ds).opt(i); if (!(x instanceof String) || !((String) x).startsWith("full:")) continue;
            String s = lower(((String) x).substring(5));
            if (s.contains(".") && h.endsWith("." + s) && !to.contains(s)) to.add(s);
        }
    }

    /** вход: cur, my, sub (профиль подписки), json (сервер со своими правилами), json_rules (без inboundTag), json_ds, own {block,direct,proxy},
     *  ends (адреса входов), near (имена сайта поставщика, near()), tags {proxy: "o:x"|"b:x", direct, block, dns}, mid и apps (правила платформы).
     *  Ответ: rules, dns (NULL — оставить DNS сервера), domainStrategy */
    public static JSONObject route(JSONObject inp) {
        try {
            JSONObject tg = inp.opt("tags") instanceof JSONObject && truthy(inp.opt("tags")) ? (JSONObject) inp.opt("tags") : new JSONObject();
            String proxy = tagOr(tg, "proxy", "o:proxy");
            String direct = "o:" + tagOr(tg, "direct", "direct"), block = "o:" + tagOr(tg, "block", "block"), dnsout = tagOr(tg, "dns", "dns-out");
            Object[] pk = rpick(inp); String kind = (String) pk[0]; JSONObject p = (JSONObject) pk[1]; boolean mine = (Boolean) pk[2];
            List<JSONObject> jr = truthy(inp.opt("json")) ? dicts(inp.opt("json_rules")) : new ArrayList<>();
            JSONArray out = new JSONArray();
            LinkedHashSet<String> eh = new LinkedHashSet<>();
            Object ends = inp.opt("ends");
            if (truthy(ends) && ends instanceof JSONArray) for (int i = 0; i < ((JSONArray) ends).length(); i++) {
                Object e = ((JSONArray) ends).opt(i); String h = strip(strip(e instanceof String ? (String) e : pyStr(e)), "[]");
                if (!h.isEmpty()) eh.add(h);
            }
            List<String> eip = new ArrayList<>(), edom = new ArrayList<>();
            for (String h : eh) if (m(R_IP4, h) || h.contains(":")) eip.add(h);
            for (String h : eh) if (!eip.contains(h)) edom.add("full:" + lower(h));
            // 1.3.4: сайт поставщика — напрямую в любом режиме: нужен, когда сервер не отвечает
            List<String> nr = new ArrayList<>(); Object no = inp.opt("near");
            if (no instanceof JSONArray) for (int i = 0; i < ((JSONArray) no).length(); i++) {
                Object x = ((JSONArray) no).opt(i); if (!(x instanceof String) || ((String) x).isEmpty()) continue;
                String s = "full:" + lower((String) x); if (!nr.contains(s)) nr.add(s);
            }
            for (String s : nr) if (!edom.contains(s)) edom.add(s);
            if (!edom.isEmpty()) out.put(rule(direct, edom, null));
            if (!eip.isEmpty()) out.put(rule(direct, null, eip));
            for (JSONObject r : dicts(inp.opt("mid"))) out.put(r);
            JSONObject own = inp.opt("own") instanceof JSONObject ? (JSONObject) inp.opt("own") : new JSONObject();
            for (String[] kt : new String[][]{{"block", block}, {"direct", direct}, {"proxy", proxy}}) {
                Object v = own.opt(kt[0]);
                List<Object>[] s = rsplit(truthy(v) ? (v instanceof String ? (String) v : pyStr(v)) : "");
                if (!s[0].isEmpty()) out.put(rule(kt[1], ls(s[0]), null));
                if (!s[1].isEmpty()) out.put(rule(kt[1], null, ls(s[1])));
            }
            for (JSONObject r : dicts(inp.opt("apps"))) out.put(r);
            JSONObject res = new JSONObject();
            if (kind.equals("keep")) {
                for (JSONObject r : jr) out.put(r);
                Object jd = inp.opt("json_ds");
                return res.put("rules", out).put("dns", JSONObject.NULL).put("domainStrategy", inDs(jd) ? jd : rds(p));
            }
            for (JSONObject r : jr) if (dnsout.equals(r.opt("outboundTag"))) out.put(r);
            for (JSONObject r : rdnsip(p, direct, proxy)) out.put(r);
            if (kind.equals("all")) { out.put(rule(direct, null, one("geoip:private"))); out.put(rule(proxy, null, null).put("network", "tcp,udp")); }
            else {
                for (String w : rorder(p).split("-")) {
                    String t, k;
                    if (w.equals("block")) { t = block; k = "Block"; } else if (w.equals("proxy")) { t = proxy; k = "Proxy"; } else { t = direct; k = "Direct"; }
                    Object a = p.opt(k + "Sites"), b = p.opt(k + "Ip");
                    List<Object> l = new ArrayList<>();
                    if (a instanceof JSONArray) for (int i = 0; i < ((JSONArray) a).length(); i++) l.add(((JSONArray) a).opt(i));
                    if (b instanceof JSONArray) for (int i = 0; i < ((JSONArray) b).length(); i++) l.add(((JSONArray) b).opt(i));
                    List<Object>[] s = rsplit(l);
                    if (!s[0].isEmpty()) out.put(rule(t, ls(s[0]), null));
                    if (!s[1].isEmpty()) out.put(rule(t, null, ls(s[1])));
                }
                out.put(rule(direct, null, one("geoip:private")));
                out.put(rule(lower(rstr(p, "GlobalProxy", "true")).equals("true") ? proxy : direct, null, null).put("network", "tcp,udp"));
            }
            boolean js = truthy(inp.opt("json"));
            Object jd = inp.opt("json_ds");
            String jds = js && !mine && inDs(jd) ? (String) jd : null;
            return res.put("rules", out).put("dns", js && !mine ? JSONObject.NULL : rdns(p, nr)).put("domainStrategy", jds != null ? jds : rds(p));
        } catch (JSONException e) { throw new IllegalStateException(e); }
    }

    /** настройки 1.1.x -> route {cur, my}: mode sub/split/global; на Windows ещё ds, dnsRemote, dnsLocal («Расширенные») */
    public static JSONObject rmigrate(JSONObject s) {
        try {
            Object md = s.opt("mode");
            String cur = "split".equals(md) ? "blocked" : "global".equals(md) ? "all" : "sub";
            String ds = truthy(s.opt("ds")) ? pyStr(s.opt("ds")) : "";
            String rem = strip(truthy(s.opt("dnsRemote")) ? pyStr(s.opt("dnsRemote")) : ""), loc = strip(truthy(s.opt("dnsLocal")) ? pyStr(s.opt("dnsLocal")) : "");
            if (!inDs(ds) && rem.isEmpty() && loc.isEmpty()) return new JSONObject().put("cur", cur).put("my", new JSONArray());
            JSONObject sub = s.opt("sub") instanceof JSONObject ? (JSONObject) s.opt("sub") : null;
            JSONObject p;
            if (cur.equals("all")) p = new JSONObject().put("GlobalProxy", "true");
            else p = sub != null ? deepCopy(sub) : blocked();
            if (cur.equals("blocked")) p.put("GlobalProxy", "false");
            p.put("id", "mine").put("Name", "Мои настройки");
            if (inDs(ds)) p.put("DomainStrategy", ds);
            if (!rem.isEmpty()) { if (!rdoh(rem).isEmpty()) p.put("RemoteDNSType", "DoH").put("RemoteDNSDomain", rem); else p.put("RemoteDNSType", "DoU").put("RemoteDNSIP", rem); }
            if (!loc.isEmpty()) { if (!rdoh(loc).isEmpty()) p.put("DomesticDNSType", "DoH").put("DomesticDNSDomain", loc); else p.put("DomesticDNSType", "DoU").put("DomesticDNSIP", loc); }
            return new JSONObject().put("cur", "mine").put("my", new JSONArray().put(p));
        } catch (JSONException e) { throw new IllegalStateException(e); }
    }

    /** ссылка incy://routing/add|onadd/…, happ://…, ://routing/…, base64 или JSON -> профиль | ошибка "off"|"bad"|"big" */
    public static Res rimport(String text) {
        String t = strip(text == null ? "" : text);
        if (cps(t) > 65536) return new Res(null, "big");
        Matcher x = R_LINK.matcher(t);
        if (x.find()) {
            if (x.group(1).equals("off")) return new Res(null, "off");
            t = strip(x.group(2));
        }
        if (!t.startsWith("{")) {
            try { t = utf8(b64(t)); } catch (IllegalArgumentException e) { return new Res(null, "bad"); }
        }
        Object o;
        try { o = pyLoads(t); } catch (IllegalArgumentException e) { return new Res(null, "bad"); }
        if (!(o instanceof JSONObject)) return new Res(null, "bad");
        JSONObject p = (JSONObject) o;
        try {
            int n = 0;
            for (String k : R_LISTS) {
                Object v = p.opt(k);
                if (isNull(v)) continue;
                if (!(v instanceof JSONArray)) return new Res(null, "bad");
                JSONArray a = (JSONArray) v;
                for (int i = 0; i < a.length(); i++) if (!(a.opt(i) instanceof String)) return new Res(null, "bad");
                n += a.length();
            }
            if (n > 5000) return new Res(null, "big");
            for (String k : R_STR) {
                if (p.has(k) && p.opt(k) instanceof Boolean) p.put(k, (Boolean) p.opt(k) ? "true" : "false");
                if (p.has(k) && !(p.opt(k) instanceof String)) return new Res(null, "bad");
            }
            if (p.has("DnsHosts")) {
                if (!(p.opt("DnsHosts") instanceof JSONObject)) return new Res(null, "bad");
                JSONObject h = (JSONObject) p.opt("DnsHosts");
                for (Iterator<String> it = h.keys(); it.hasNext(); ) if (!(h.opt(it.next()) instanceof String)) return new Res(null, "bad");
            }
            for (String k : new String[]{"Geoipurl", "Geositeurl"}) if (p.has(k) && rdoh(p.getString(k)).isEmpty()) p.put(k, "");
            if (p.has("DomainStrategy") && !inDs(p.opt("DomainStrategy"))) p.remove("DomainStrategy");
            if (p.has("RouteOrder") && !rorder(p).equals(lower(p.getString("RouteOrder")))) p.remove("RouteOrder");
            p.remove("id");
            String nm = or(rstr(p, "Name"), "Профиль");
            if (cps(nm) > 40) nm = nm.substring(0, nm.offsetByCodePoints(0, 40));
            p.put("Name", nm);
            return new Res(p, null);
        } catch (JSONException e) { return new Res(null, "bad"); }
    }

    public static String rexport(JSONObject p) {
        JSONObject q = new JSONObject();
        try { for (Iterator<String> it = p.keys(); it.hasNext(); ) { String k = it.next(); if (!k.equals("id")) q.put(k, p.opt(k)); } } catch (JSONException e) { throw new IllegalStateException(e); }
        return "incy://routing/add/" + java.util.Base64.getEncoder().encodeToString(pyDumps(q, true).getBytes(StandardCharsets.UTF_8));
    }

    /** route с экрана -> route | текст ошибки: свои профили проверяются как при импорте, не больше 20 */
    public static Res rcheck(JSONObject r) {
        try {
            JSONArray my = r.opt("my") instanceof JSONArray ? (JSONArray) r.opt("my") : new JSONArray();
            if (my.length() > 20) return new Res(null, "не больше 20 своих профилей");
            JSONArray out = new JSONArray(); List<Object> ids = new ArrayList<>();
            for (int i = 0; i < my.length(); i++) {
                Object xo = my.opt(i);
                if (!(xo instanceof JSONObject)) return new Res(null, "профиль без номера");
                JSONObject x = (JSONObject) xo; Object id = x.opt("id");
                String ids0 = truthy(id) ? pyStr(id) : "";
                if (!R_ID.matcher(ids0).matches() || "sub".equals(id) || "blocked".equals(id) || "all".equals(id)) return new Res(null, "профиль без номера");
                Res pr = rimport(pyDumps(x, false));
                if (pr.err != null) {
                    Object nm = x.opt("Name");
                    return new Res(null, "«" + (truthy(nm) ? pyStr(nm) : pyStr(id)) + "»: " + (RERR.containsKey(pr.err) ? RERR.get(pr.err) : pr.err));
                }
                pr.v.put("id", id); out.put(pr.v); ids.add(id);
            }
            Object co = r.opt("cur"); String cur = truthy(co) ? pyStr(co) : "sub";
            if (!cur.equals("sub") && !cur.equals("blocked") && !cur.equals("all") && !ids.contains(cur)) cur = "sub";
            return new Res(new JSONObject().put("cur", cur).put("my", out), null);
        } catch (JSONException e) { return new Res(null, "профиль без номера"); }
    }

    // ---------- вырезание из журнала для «Скопировать» и «Поделиться»: порядок важен, тот же в niiiiii_connect.py и Routing.cs ----------
    static final Pattern[] R_MASK = {
        Pattern.compile("(?:vless|vmess|trojan|ssr?|hy2|hysteria2?|tuic|wireguard|wg|incy|happ|https?|sub)://[^ \\t\\r\\n\"'<>]+", Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | U),
        Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+", U),
        Pattern.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", U),
        Pattern.compile("(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![0-9A-Za-z:])|(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?(?![0-9A-Za-z:])", U),
        Pattern.compile("(?<![0-9.])[0-9]{1,3}(?:\\.[0-9]{1,3}){3}(?![0-9.])", U),
        Pattern.compile("(?<![A-Za-z0-9_+=-])(?=[A-Za-z0-9_+=-]*[0-9])(?=[A-Za-z0-9_+=-]*[A-Za-z])[A-Za-z0-9_+=-]{16,}(?![A-Za-z0-9_+=-])", U),
    };
    static final String[] R_MASK_TO = {"[ссылка]", "[почта]", "[ключ]", "[адрес]", "[адрес]", "[ключ]"};
    static final java.util.Set<String> R_KEEP = new java.util.HashSet<>(java.util.Arrays.asList("127.0.0.1", "0.0.0.0", "::1", "::"));

    /** ссылки, почта, ключи, адреса и имена наших серверов -> [метки] */
    public static String rmask(String text, Collection<String> hosts) {
        String s = String.valueOf(text);
        TreeSet<String> hs = new TreeSet<>((a, b) -> cps(a) != cps(b) ? cps(b) - cps(a) : a.compareTo(b));
        if (hosts != null) for (String h0 : hosts) {
            String h = strip(strip(String.valueOf(h0)), "[]");
            if (cps(h) > 3 && !risip(h)) hs.add(lower(h));
        }
        for (String h : hs) s = Pattern.compile(Pattern.quote(h), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE).matcher(s).replaceAll(Matcher.quoteReplacement("[сервер]"));
        for (int k = 0; k < R_MASK.length; k++) {
            Matcher x = R_MASK[k].matcher(s); StringBuffer b = new StringBuffer();
            while (x.find()) x.appendReplacement(b, Matcher.quoteReplacement(R_KEEP.contains(x.group()) ? x.group() : R_MASK_TO[k]));
            x.appendTail(b); s = b.toString();
        }
        return s;
    }

    // ---------- base64 и JSON как в Python ----------
    static String utf8(byte[] b) {
        try { return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b)).toString(); }
        catch (java.nio.charset.CharacterCodingException e) { throw new IllegalArgumentException("utf-8"); }
    }
    /** b64() эталона: url-safe и без «=», лишние знаки пропускаются (как base64.b64decode без validate) */
    public static byte[] b64(String s0) {
        String s = strip(s0).replace('-', '+').replace('_', '/').replace("\r", "").replace("\n", "");
        StringBuilder sb = new StringBuilder(s); for (int i = 0; i < ((4 - s.length() % 4) % 4); i++) sb.append('=');
        s = sb.toString();
        if (nonAscii(s)) throw new IllegalArgumentException("не ASCII");
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream(); int quad = 0, pads = 0, left = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '=') { if (quad >= 2 && quad + ++pads >= 4) return o.toByteArray(); continue; }
            int v = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1;
            if (v < 0) continue;
            pads = 0;
            switch (quad) {
                case 0: quad = 1; left = v; break;
                case 1: quad = 2; o.write((left << 2) | (v >> 4)); left = v & 0x0f; break;
                case 2: quad = 3; o.write(((left << 4) | (v >> 2)) & 0xff); left = v & 0x03; break;
                default: quad = 0; o.write(((left << 6) | v) & 0xff); left = 0;
            }
        }
        if (quad != 0) throw new IllegalArgumentException("Incorrect padding");
        return o.toByteArray();
    }

    /** json.loads Python: строгий JSON (плюс NaN и Infinity), объекты — JSONObject, null — JSONObject.NULL. Ошибка — IllegalArgumentException */
    public static Object pyLoads(String s) {
        int[] i = {0}; ws(s, i);
        Object v = val(s, i, 0); ws(s, i);
        if (i[0] != s.length()) throw new IllegalArgumentException("лишнее после JSON");
        return v;
    }
    static void ws(String s, int[] i) { while (i[0] < s.length() && " \t\n\r".indexOf(s.charAt(i[0])) >= 0) i[0]++; }
    static boolean lit(String s, int[] i, String w) { if (s.startsWith(w, i[0])) { i[0] += w.length(); return true; } return false; }
    static Object val(String s, int[] i, int depth) {
        if (depth > 500) throw new IllegalArgumentException("слишком глубоко");
        if (i[0] >= s.length()) throw new IllegalArgumentException("конец");
        char c = s.charAt(i[0]);
        try {
            if (c == '{') {
                i[0]++; JSONObject o = new JSONObject(); ws(s, i);
                if (i[0] < s.length() && s.charAt(i[0]) == '}') { i[0]++; return o; }
                while (true) {
                    if (i[0] >= s.length() || s.charAt(i[0]) != '"') throw new IllegalArgumentException("ключ");
                    String k = str(s, i); ws(s, i);
                    if (i[0] >= s.length() || s.charAt(i[0]) != ':') throw new IllegalArgumentException(":");
                    i[0]++; ws(s, i); Object v = val(s, i, depth + 1);
                    o.put(k, v); ws(s, i);           // повтор ключа: место первого, значение последнего, как в Python
                    if (i[0] < s.length() && s.charAt(i[0]) == ',') { i[0]++; ws(s, i); continue; }
                    if (i[0] < s.length() && s.charAt(i[0]) == '}') { i[0]++; return o; }
                    throw new IllegalArgumentException("}");
                }
            }
            if (c == '[') {
                i[0]++; JSONArray a = new JSONArray(); ws(s, i);
                if (i[0] < s.length() && s.charAt(i[0]) == ']') { i[0]++; return a; }
                while (true) {
                    a.put(val(s, i, depth + 1)); ws(s, i);
                    if (i[0] < s.length() && s.charAt(i[0]) == ',') { i[0]++; ws(s, i); continue; }
                    if (i[0] < s.length() && s.charAt(i[0]) == ']') { i[0]++; return a; }
                    throw new IllegalArgumentException("]");
                }
            }
        } catch (JSONException e) { throw new IllegalArgumentException(e.getMessage()); }
        if (c == '"') return str(s, i);
        if (lit(s, i, "null")) return JSONObject.NULL;
        if (lit(s, i, "true")) return Boolean.TRUE;
        if (lit(s, i, "false")) return Boolean.FALSE;
        if (lit(s, i, "NaN")) return Double.NaN;
        if (lit(s, i, "Infinity")) return Double.POSITIVE_INFINITY;
        if (lit(s, i, "-Infinity")) return Double.NEGATIVE_INFINITY;
        int a = i[0], j = a;
        if (j < s.length() && s.charAt(j) == '-') j++;
        if (j < s.length() && s.charAt(j) == '0') j++;
        else if (j < s.length() && s.charAt(j) >= '1' && s.charAt(j) <= '9') { while (j < s.length() && dig(s.charAt(j))) j++; }
        else throw new IllegalArgumentException("значение");
        boolean fl = false;
        if (j + 1 < s.length() && s.charAt(j) == '.' && dig(s.charAt(j + 1))) { fl = true; j++; while (j < s.length() && dig(s.charAt(j))) j++; }
        if (j < s.length() && (s.charAt(j) == 'e' || s.charAt(j) == 'E')) {
            int k = j + 1; if (k < s.length() && (s.charAt(k) == '+' || s.charAt(k) == '-')) k++;
            if (k < s.length() && dig(s.charAt(k))) { fl = true; j = k; while (j < s.length() && dig(s.charAt(j))) j++; }
        }
        String num = s.substring(a, j); i[0] = j;
        if (fl) return Double.parseDouble(num);
        BigInteger bi = new BigInteger(num);
        if (bi.bitLength() < 32) return bi.intValue();
        if (bi.bitLength() < 64) return bi.longValue();
        return bi;
    }
    static boolean dig(char c) { return c >= '0' && c <= '9'; }
    static String str(String s, int[] i) {
        StringBuilder b = new StringBuilder(); i[0]++;
        while (true) {
            if (i[0] >= s.length()) throw new IllegalArgumentException("строка не закрыта");
            char c = s.charAt(i[0]++);
            if (c == '"') return b.toString();
            if (c < 0x20) throw new IllegalArgumentException("управляющий знак");
            if (c != '\\') { b.append(c); continue; }
            if (i[0] >= s.length()) throw new IllegalArgumentException("\\");
            char e = s.charAt(i[0]++);
            switch (e) {
                case '"': b.append('"'); break; case '\\': b.append('\\'); break; case '/': b.append('/'); break;
                case 'b': b.append('\b'); break; case 'f': b.append('\f'); break; case 'n': b.append('\n'); break;
                case 'r': b.append('\r'); break; case 't': b.append('\t'); break;
                case 'u': {
                    if (i[0] + 4 > s.length()) throw new IllegalArgumentException("\\u");
                    String h = s.substring(i[0], i[0] + 4);
                    if (!h.matches("[0-9a-fA-F]{4}")) throw new IllegalArgumentException("\\u");
                    b.append((char) Integer.parseInt(h, 16)); i[0] += 4; break;
                }
                default: throw new IllegalArgumentException("\\" + e);
            }
        }
    }

    /** json.dumps Python с ensure_ascii=False: compact — separators (",", ":"), иначе (", ", ": ") */
    public static String pyDumps(Object v, boolean compact) { StringBuilder b = new StringBuilder(); dump(b, v, compact ? "," : ", ", compact ? ":" : ": "); return b.toString(); }
    static void dump(StringBuilder b, Object v, String is, String ks) {
        if (isNull(v)) b.append("null");
        else if (v instanceof Boolean) b.append((Boolean) v ? "true" : "false");
        else if (v instanceof String) quote(b, (String) v);
        else if (v instanceof Double || v instanceof Float) {
            double d = ((Number) v).doubleValue();
            b.append(Double.isNaN(d) ? "NaN" : Double.isInfinite(d) ? (d > 0 ? "Infinity" : "-Infinity") : pyFloat(d));
        }
        else if (v instanceof Number) b.append(v.toString());
        else if (v instanceof JSONArray) {
            JSONArray a = (JSONArray) v; b.append('[');
            for (int i = 0; i < a.length(); i++) { if (i > 0) b.append(is); dump(b, a.opt(i), is, ks); }
            b.append(']');
        } else if (v instanceof JSONObject) {
            JSONObject o = (JSONObject) v; b.append('{'); boolean f = true;
            for (Iterator<String> it = o.keys(); it.hasNext(); ) { String k = it.next(); if (!f) b.append(is); f = false; quote(b, k); b.append(ks); dump(b, o.opt(k), is, ks); }
            b.append('}');
        } else quote(b, String.valueOf(v));
    }
    static void quote(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break; case '\\': b.append("\\\\"); break; case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break; case '\t': b.append("\\t"); break; case '\b': b.append("\\b"); break; case '\f': b.append("\\f"); break;
                default: if (c < 0x20) b.append(String.format(Locale.ROOT, "\\u%04x", (int) c)); else b.append(c);
            }
        }
        b.append('"');
    }
    /** repr(float) Python: кратчайшие цифры; экспонента при порядке < -4 или >= 16 */
    static String pyFloat(double d) {
        if (Double.isNaN(d)) return "nan";
        if (Double.isInfinite(d)) return d > 0 ? "inf" : "-inf";
        if (d == 0) return (1 / d < 0) ? "-0.0" : "0.0";
        BigDecimal x = new BigDecimal(Double.toString(d)).stripTrailingZeros();
        String digits = x.unscaledValue().abs().toString(); int exp = digits.length() - 1 - x.scale();
        String sign = d < 0 ? "-" : "";
        if (exp < -4 || exp >= 16) {
            String mnt = digits.length() > 1 ? digits.charAt(0) + "." + digits.substring(1) : digits;
            return sign + mnt + "e" + (exp < 0 ? "-" : "+") + (Math.abs(exp) < 10 ? "0" : "") + Math.abs(exp);
        }
        String p = x.abs().toPlainString();
        return sign + (p.contains(".") ? p : p + ".0");
    }
}
