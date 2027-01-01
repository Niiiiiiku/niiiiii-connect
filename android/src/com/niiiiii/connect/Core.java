package com.niiiiii.connect;

import android.content.Context;
import android.os.Build;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Подписки, серверы, сборка конфига Xray — как niiiiii_connect.py и Core.cs. Хранение: JSON в папке приложения. */
public final class Core {
    public static final String VER = "1.4.3";   // = versionName в AndroidManifest.xml, build.sh сверяет
    static final Pattern LINK = Pattern.compile("^(vless|vmess|trojan|ss|hysteria2|hy2)://.*", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    static final String MANUAL = "manual";
    // 11.12, аудит: вход SOCKS только для проверки связи — порт случайный, логин и пароль новые при каждом запуске,
    // иначе любое приложение на телефоне могло бы пройти через него и узнать сервер и страну выхода
    static final SecureRandom RND = new SecureRandom();
    public static final int SOCKS = 20000 + RND.nextInt(40000);
    static final String SU = rnd(), SP = rnd();
    static String rnd() { byte[] b = new byte[18]; RND.nextBytes(b); return Base64.encodeToString(b, Base64.NO_WRAP | Base64.URL_SAFE | Base64.NO_PADDING); }

    final File dir;
    public JSONArray subs, srvs;
    public JSONObject set;
    public final Map<String, Integer> pings = new ConcurrentHashMap<>();
    public final Map<String, Long> realAt = new ConcurrentHashMap<>();     // 13.12: когда мерили реальную задержку — быстрый пинг её 10 минут не перезаписывает
    static Core inst;

    public static synchronized Core get(Context c) { if (inst == null) inst = new Core(c.getApplicationContext()); return inst; }

    final Context ctx;      // для переподключения из таймера «Подробно на час»; null в проверках без Android
    Core(Context c) { this(c.getFilesDir(), c); }
    /** для проверок в dalvikvm: только папка с данными */
    Core(File d, Context c) {
        dir = d; ctx = c;
        subs = readArr("subs.json"); srvs = readArr("servers.json");
        set = readObj("settings.json");
        try {
            if (!set.has("mode")) set.put("mode", "sub"); if (!set.has("hwid")) set.put("hwid", true); if (!set.has("auto")) set.put("auto", false);
            if (!set.has("rules")) set.put("rules", new JSONObject().put("proxy", "").put("direct", "").put("block", "")); if (!set.has("apps")) set.put("apps", new JSONArray()); if (!set.has("poff")) set.put("poff", new JSONArray()); if (!set.has("autoupd")) set.put("autoupd", true);
            // 1.2.0: профили маршрутизации; mode и rules остаются и пишутся дальше — откат на 1.1.20 не теряет выбор
            if (set.optJSONObject("route") == null) set.put("route", Routing.rmigrate(Routing.copy(set).put("sub", subRoute() == null ? JSONObject.NULL : subRoute())));
        } catch (JSONException ignored) { }
        if (ctx != null) startLogvTimer();
    }
    /** профиль маршрутизации первой подписки, где он есть (как subroute эталона) */
    JSONObject subRoute() {
        for (int i = 0; i < subs.length(); i++) { JSONObject s = subs.optJSONObject(i); if (s != null && s.optJSONObject("routing") != null) return s.optJSONObject("routing"); }
        return null;
    }

    // ---------- журнал (1.2.0): записи {t, lv, src, m}; lv: e ошибки, w важное, i всё, d отладка; программа — 500 в памяти ----------
    static final java.util.ArrayDeque<JSONObject> LOG = new java.util.ArrayDeque<>();
    public static void note(String s) { note(s, "i"); }
    public static void note(String s, String lv) {
        try { if (android.util.Log.isLoggable("NiiiiiiConnect", android.util.Log.VERBOSE)) android.util.Log.v("NiiiiiiConnect", s); } catch (Throwable ignored) { }      // только по adb setprop, для проверок
        try { JSONObject e = new JSONObject().put("t", System.currentTimeMillis()).put("lv", lv).put("src", "app").put("m", s);
            synchronized (LOG) { LOG.addLast(e); while (LOG.size() > 500) LOG.removeFirst(); } } catch (JSONException ignored) { }
    }
    static final long LOG_MAX = 512 * 1024;
    /** журналы ядра больше 512 КБ — прошлая часть остаётся в name.1 (при каждом подключении, как эталон) */
    void rotate(String n) { File f = new File(dir, n); if (f.length() > LOG_MAX) { File o = new File(dir, n + ".1"); o.delete(); f.renameTo(o); } }
    /** конец файла без чтения его целиком */
    String tail(String n, int size) {
        File f = new File(dir, n); if (!f.exists()) return "";
        try (java.io.RandomAccessFile r = new java.io.RandomAccessFile(f, "r")) {
            long st = Math.max(0, r.length() - size); r.seek(st); byte[] b = new byte[(int) (r.length() - st)]; r.readFully(b); return new String(b, StandardCharsets.UTF_8);
        } catch (Exception e) { return ""; }
    }
    static final Pattern XLINE = Pattern.compile("^([0-9]{4})/([0-9][0-9])/([0-9][0-9]) ([0-9][0-9]):([0-9][0-9]):([0-9][0-9])(?:\\.[0-9]+)? (?:\\[([A-Za-z0-9_]+)\\] )?(.*)$", Pattern.UNIX_LINES);
    static String xlv(String s) { return "Error".equals(s) ? "e" : "Warning".equals(s) ? "w" : "Debug".equals(s) ? "d" : "i"; }
    /** записи программы и ядра (xray.log, access.log) по времени, последние 800 */
    public List<JSONObject> logItems() {
        List<JSONObject> out; synchronized (LOG) { out = new ArrayList<>(LOG); }
        for (String n : new String[]{"xray.log", "access.log"}) {
            String[] ls = tail(n, 128 * 1024).split("\\r?\\n");
            for (int i = Math.max(0, ls.length - 400); i < ls.length; i++) {
                Matcher m = XLINE.matcher(ls[i]); if (!m.find()) continue;
                // время в строках ядра — UTC: Go на Android не знает часового пояса системы (проверено на эмуляторе 22.12)
                java.util.Calendar c = java.util.Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC"));
                c.set(Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)) - 1, Integer.parseInt(m.group(3)), Integer.parseInt(m.group(4)), Integer.parseInt(m.group(5)), Integer.parseInt(m.group(6)));
                c.set(java.util.Calendar.MILLISECOND, 0);
                try { out.add(new JSONObject().put("t", c.getTimeInMillis()).put("lv", xlv(m.group(7))).put("src", "core").put("m", m.group(8))); } catch (JSONException ignored) { }
            }
        }
        java.util.Collections.sort(out, (a, b) -> Long.compare(a.optLong("t"), b.optLong("t")));
        return out.size() > 800 ? new ArrayList<>(out.subList(out.size() - 800, out.size())) : out;
    }
    static int lvn(String l) { return "e".equals(l) ? 0 : "w".equals(l) ? 1 : "d".equals(l) ? 3 : 2; }
    public List<JSONObject> logPick(String lv, String q) {
        q = q == null ? "" : q.toLowerCase(java.util.Locale.ROOT); int lim = lvn(lv); List<JSONObject> r = new ArrayList<>();
        for (JSONObject x : logItems()) if (lvn(x.optString("lv")) <= lim && (q.isEmpty() || x.optString("m").toLowerCase(java.util.Locale.ROOT).contains(q))) r.add(x);
        return r;
    }
    public static String logText(List<JSONObject> items) {
        java.text.SimpleDateFormat f = new java.text.SimpleDateFormat("dd.MM HH:mm:ss", java.util.Locale.ROOT); StringBuilder b = new StringBuilder();
        for (JSONObject x : items) {
            String l = x.optString("lv"); if (b.length() > 0) b.append('\n');
            b.append(f.format(new java.util.Date(x.optLong("t")))).append("  ").append("e".equals(l) ? "ошибка" : "w".equals(l) ? "важное" : "d".equals(l) ? "отладка" : "инфо")
             .append("  ").append("core".equals(x.optString("src")) ? "ядро" : "приложение").append("  ").append(x.optString("m"));
        }
        return b.toString();
    }
    /** имена серверов для вырезания: адреса входов всех серверов и хосты ссылок подписок */
    public List<String> maskHosts() {
        Set<String> h = new java.util.LinkedHashSet<>();
        for (int i = 0; i < srvs.length(); i++) { JSONObject s = srvs.optJSONObject(i); if (s != null) h.addAll(endHosts(s)); }
        for (int i = 0; i < subs.length(); i++) { JSONObject s = subs.optJSONObject(i); String u = s == null ? "" : s.optString("url"); if (!u.isEmpty()) try { String x = new URL(u).getHost(); if (x != null && !x.isEmpty()) h.add(x); } catch (Exception ignored) { } }
        h.remove(""); return new ArrayList<>(h);
    }

    // ---------- «Подробно на час» (1.2.0): set.logv — конец в мс; ядро debug и журнал соединений ----------
    public boolean logvOn() { return set.optLong("logv", 0) > System.currentTimeMillis(); }
    /** включить или выключить; при подключении ядро перезапускается (перерыв около секунды) */
    public void logvSet(boolean on) {
        try { set.put("logv", on ? System.currentTimeMillis() + LOGV_MS : 0); } catch (JSONException ignored) { }
        save(); note("подробный журнал " + (on ? "включён на час" : "выключен"), "w");
        if (NcVpn.on && ctx != null) reconnect();
    }
    void reconnect() {
        NcVpn.err = ""; NcVpn.busy = true;          // как MainActivity.startVpn: ожидание подключения видит запуск сразу
        try { android.content.Intent i = new android.content.Intent(ctx, NcVpn.class).setAction(NcVpn.START);
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i); else ctx.startService(i); }
        catch (Exception e) { NcVpn.busy = false; note("переподключение: " + e.getMessage(), "e"); }
    }
    /** таймер на всё время жизни программы (и при свёрнутом окне: подключение держит программу службой). После перезапуска
     *  программы истёкший срок тоже выключается: Core создаётся заново, первая проверка — сразу */
    void startLogvTimer() {
        Thread t = new Thread(() -> {
            while (true) {
                try { if (set.optLong("logv", 0) != 0 && !logvOn()) logvSet(false); } catch (Exception e) { note("подробный журнал: " + e.getMessage(), "e"); }
                try { Thread.sleep(LOGV_TICK); } catch (InterruptedException e) { return; }
            }
        }, "logv"); t.setDaemon(true); t.start();
    }
    static final long LOGV_MS = 3600_000L, LOGV_TICK = 30_000L;
    /** подписка Niiiiii VPS: домен по отпечатку (как OurSub на Windows) — в открытом коде нет адреса */
    public static boolean ours(String url) {
        try { String[] h = new URL(url).getHost().toLowerCase(java.util.Locale.ROOT).split("\\."); return h.length >= 2 && sha(h[h.length - 2] + "." + h[h.length - 1]).startsWith("3fe80bf3d96f5372"); }
        catch (Exception e) { return false; }
    }
    /** 11.12, 1.1.10: программы, которым в России нужен сервер. Их адреса идут через сервер всегда, кроме выключенных в «Программы» (set.poff).
     *  Android не говорит ядру, какая программа открыла соединение, поэтому правило — по адресам самой программы. */
    static final String[][] KNOWN = {
        {"com.openai.chatgpt", "geosite:openai"}, {"com.openai.sora", "geosite:openai"},
        {"com.anthropic.claude", "geosite:anthropic,domain:claude.ai,domain:claude.com"},
        {"ai.perplexity.app.android", "domain:perplexity.ai,domain:pplx.ai,domain:perplexity.com"},
        {"com.google.android.apps.bard", "geosite:category-ai-!cn,domain:gemini.google.com"},
        {"com.google.android.apps.labs.language.tailwind", "geosite:category-ai-!cn,domain:notebooklm.google.com,domain:notebooklm.google"},
        {"ai.x.grok", "domain:grok.com,domain:x.ai"}, {"com.microsoft.copilot", "geosite:category-ai-!cn,domain:copilot.microsoft.com"},
        {"ai.character.app", "domain:character.ai"},
        {"com.instagram.android", "geosite:instagram,geosite:meta"}, {"com.instagram.barcelona", "geosite:instagram,geosite:meta,domain:threads.net,domain:threads.com"},
        {"com.facebook.katana", "geosite:facebook,geosite:meta"}, {"com.facebook.orca", "geosite:facebook,geosite:meta"},
        {"com.whatsapp", "geosite:meta,domain:whatsapp.com,domain:whatsapp.net"}, {"com.whatsapp.w4b", "geosite:meta,domain:whatsapp.com,domain:whatsapp.net"},
        {"com.twitter.android", "geosite:twitter"}, {"com.linkedin.android", "geosite:linkedin"},
        {"org.thoughtcrime.securesms", "domain:signal.org,domain:whispersystems.org,domain:signal.art"}, {"com.viber.voip", "domain:viber.com"},
        {"org.telegram.messenger", "geosite:telegram"}, {"org.telegram.messenger.web", "geosite:telegram"}, {"org.thunderdog.challegram", "geosite:telegram"},
        {"com.discord", "geosite:discord"}, {"com.snapchat.android", "domain:snapchat.com,domain:sc-cdn.net,domain:snap-dev.net,domain:snapkit.com"},
        {"com.spotify.music", "geosite:spotify"}, {"com.netflix.mediaclient", "geosite:netflix"},
        {"com.google.android.youtube", "geosite:youtube"}, {"com.google.android.apps.youtube.music", "geosite:youtube"},
        {"com.patreon.android", "domain:patreon.com,domain:patreonusercontent.com"}, {"com.soundcloud.android", "domain:soundcloud.com,domain:sndcdn.com"},
        {"notion.id", "geosite:notion"}, {"com.canva.editor", "geosite:canva"},
        {"com.roblox.client", "domain:roblox.com,domain:rbxcdn.com,domain:rbx.com"}, {"com.figma.mirror", "domain:figma.com"},
    };
    static boolean known(String pkg) { for (String[] k : KNOWN) if (k[0].equals(pkg)) return true; return false; }

    /** теги исходящих, которые не считаем в скорости: напрямую, блок, DNS */
    public volatile Set<String> skip = new HashSet<>();

    // ---------- файлы ----------
    String read(String n) {
        try (InputStream in = new java.io.FileInputStream(new File(dir, n))) { return new String(readAll(in), StandardCharsets.UTF_8); } catch (Exception e) { return null; }
    }
    JSONArray readArr(String n) { try { String s = read(n); return s == null ? new JSONArray() : new JSONArray(s); } catch (JSONException e) { return new JSONArray(); } }
    JSONObject readObj(String n) { try { String s = read(n); return s == null ? new JSONObject() : new JSONObject(s); } catch (JSONException e) { return new JSONObject(); } }
    void write(String n, String v) {
        File t = new File(dir, n + ".t");
        try (FileOutputStream o = new FileOutputStream(t)) { o.write(v.getBytes(StandardCharsets.UTF_8)); } catch (Exception e) { return; }
        t.renameTo(new File(dir, n));
    }
    public synchronized void save() { write("subs.json", subs.toString()); write("servers.json", srvs.toString()); write("settings.json", set.toString()); }
    static byte[] readAll(InputStream in) throws java.io.IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream(); byte[] buf = new byte[16384]; int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        return b.toByteArray();
    }

    String hwid() {
        String h = read("hwid"); if (h != null && h.trim().length() > 3) return h.trim();
        h = UUID.randomUUID().toString().toUpperCase(); write("hwid", h); return h;
    }

    JSONObject sub(String id) {
        for (int i = 0; i < subs.length(); i++) { JSONObject s = subs.optJSONObject(i); if (s != null && id.equals(s.optString("id"))) return s; }
        return null;
    }
    public static String key(JSONObject s) { return s.optString("sub") + "|" + s.optString("name"); }
    public JSONObject server(String k) {
        for (int i = 0; i < srvs.length(); i++) { JSONObject s = srvs.optJSONObject(i); if (key(s).equals(k)) return s; }
        return srvs.length() > 0 ? srvs.optJSONObject(0) : null;
    }

    // ---------- добавление и обновление ----------
    public synchronized String add(String text) throws JSONException {
        text = text.trim();
        if (LINK.matcher(text).matches() || text.contains("\n")) {
            JSONObject m = sub(MANUAL);
            if (m == null) { m = new JSONObject().put("id", MANUAL).put("name", "Мои серверы").put("url", ""); subs.put(m); }
            int n = 0; Set<String> have = names(MANUAL);
            for (String l : text.split("\\r?\\n")) for (String x : l.trim().split("\\s+(?=(?i:vless|vmess|trojan|ss|hysteria2|hy2)://)")) {
                x = x.trim(); if (!LINK.matcher(x).matches()) continue;
                JSONArray got = parse(MANUAL, x);
                for (int i = 0; i < got.length(); i++) { JSONObject s = got.getJSONObject(i); String nm = uniq(s.getString("name"), have); have.add(nm); s.put("name", nm); srvs.put(s); n++; }
            }
            m.put("count", names(MANUAL).size()).put("updated", System.currentTimeMillis()); save();
            return n > 0 ? null : "в тексте нет ссылок серверов";
        }
        if (!text.matches("(?i)^https?://.*")) return "это не ссылка подписки и не ссылка сервера";
        for (int i = 0; i < subs.length(); i++) if (text.equals(subs.getJSONObject(i).optString("url"))) return update(subs.getJSONObject(i));
        JSONObject s = new JSONObject().put("id", sha(text).substring(0, 10)).put("url", text).put("name", host(text));
        subs.put(s); String e = update(s);
        if (e != null && names(s.getString("id")).isEmpty()) { remove(s.getString("id")); }
        return e;
    }
    Set<String> names(String sub) {
        Set<String> h = new HashSet<>();
        for (int i = 0; i < srvs.length(); i++) { JSONObject s = srvs.optJSONObject(i); if (sub.equals(s.optString("sub"))) h.add(s.optString("name")); }
        return h;
    }
    /** 12.12 (владелец: «почему он сам не обновляет при подключении или каждый час»): подписки обновляются сами, как в Windows —
     *  раз в profile-update-interval часов (сервер шлёт 1), без заголовка раз в 12; после неудачи не чаще раза в 10 минут.
     *  Зовут: открытие программы, подключение (fresh — подписке старше 10 минут) и фоновый обход раз в 10 минут, пока программа в памяти.
     *  0 — ничего, 1 — обновилось, 2 — у выбранного сервера сменился ключ или адрес: переподключиться */
    public int updateDue() { return updateDue(false); }
    public synchronized int updateDue(boolean fresh) {
        boolean any = false; long now = System.currentTimeMillis();
        JSONObject cur = server(set.optString("line")); String before = cur == null ? null : cur.toString();
        try {
            for (int i = 0; i < subs.length(); i++) {
                JSONObject s = subs.getJSONObject(i); if (MANUAL.equals(s.optString("id")) || s.optString("url").isEmpty()) continue;
                long every = fresh ? 600_000L : 3600_000L * (s.optInt("hours", 0) > 0 ? s.optInt("hours") : 12);
                if (now - s.optLong("updated", 0) < every || now - s.optLong("tried", 0) < 600_000L) continue;
                s.put("tried", now); if (update(s) == null) any = true;
            }
        } catch (Exception e) { note("автообновление подписок: " + e.getMessage(), "w"); }
        if (!any) return 0;
        note("подписки обновлены сами");
        JSONObject now2 = server(set.optString("line"));
        return before != null && (now2 == null || !now2.toString().equals(before)) ? 2 : 1;
    }
    public String updateAll() throws JSONException {
        String err = null;
        for (int i = 0; i < subs.length(); i++) { String e = update(subs.getJSONObject(i)); if (err == null) err = e; }
        return err;
    }
    /** 1.3.2: сказать кабинету «включено» или «пауза», чтобы кнопка в нём показывала правду. Только своей подписке; не вышло — три попытки */
    void tell(final boolean on) {
        new Thread(() -> {
            for (int n = 0; n < 3 && NcVpn.on == on; n++) {
                boolean ok = true;
                for (int i = 0; i < subs.length(); i++) {
                    JSONObject x = subs.optJSONObject(i); String u = x == null ? "" : x.optString("url"); if (!ours(u) || !set.optBoolean("hwid", true)) continue;
                    try {
                        HttpURLConnection q = (HttpURLConnection) new URL(u).openConnection(); q.setConnectTimeout(8000); q.setReadTimeout(8000);
                        q.setRequestProperty("User-Agent", "NiiiiiiConnect/" + VER + " (Android)"); q.setRequestProperty("X-Hwid", hwid()); q.setRequestProperty("X-Device-OS", "Android");
                        q.setRequestProperty("X-Ver-OS", Build.VERSION.RELEASE); q.setRequestProperty("X-Device-Model", Build.MANUFACTURER + " " + Build.MODEL);
                        String d = set.optString("tap"); q.setRequestProperty("X-Nc-State", (on ? "on" : "off") + (d.isEmpty() ? "" : "." + d));
                        ok &= q.getResponseCode() == 200; q.disconnect();
                    } catch (Exception e) { ok = false; }
                }
                if (ok) return;
                try { Thread.sleep(2000); } catch (InterruptedException e) { return; }
            }
        }, "tell").start();
    }

    public String update(JSONObject s) throws JSONException {
        if (MANUAL.equals(s.optString("id"))) return null;
        String body; Map<String, List<String>> h;
        try {
            HttpURLConnection q = (HttpURLConnection) new URL(s.getString("url")).openConnection();
            q.setConnectTimeout(20000); q.setReadTimeout(25000);
            q.setRequestProperty("User-Agent", "NiiiiiiConnect/" + VER + " (Android)");
            if (set.optBoolean("hwid", true)) {
                q.setRequestProperty("X-Hwid", hwid()); q.setRequestProperty("X-Device-OS", "Android");
                q.setRequestProperty("X-Ver-OS", Build.VERSION.RELEASE); q.setRequestProperty("X-Device-Model", Build.MANUFACTURER + " " + Build.MODEL);
            }
            int code = q.getResponseCode();
            if (code != 200) { s.put("error", "сервер подписки ответил " + code); save(); return s.getString("error"); }
            try (InputStream in = q.getInputStream()) { body = new String(readAll(in), StandardCharsets.UTF_8); }
            h = q.getHeaderFields();
        } catch (Exception e) { s.put("error", String.valueOf(e.getMessage())); save(); return s.getString("error"); }
        JSONArray list = parse(s.getString("id"), body);
        if (list.length() == 0) { s.put("error", "в ответе нет серверов"); save(); return s.getString("error"); }
        String t = hdr(h, "profile-title"); if (!t.isEmpty()) s.put("name", t);
        try { s.put("hours", Integer.parseInt(hdr(h, "profile-update-interval").trim())); } catch (Exception ignored) { }   // 12.12
        String ui = hdr(h, "subscription-userinfo");
        for (String k : new String[]{"upload", "download", "total", "expire"}) { Matcher m = Pattern.compile(k + "\\s*=\\s*(\\d+)").matcher(ui); s.put(k, m.find() ? Long.parseLong(m.group(1)) : 0); }
        s.put("web", hdr(h, "profile-web-page-url")); s.put("support", hdr(h, "support-url"));
        String an = hdr(h, "announce"); s.put("announce", an.length() > 300 ? an.substring(0, 300) : an);   // 12.12: уведомление кабинета   // 11.12: кнопка «Продлить» на главном экране
        try { s.put("geoh", Integer.parseInt(hdr(h, "routing-geo-update-interval").trim())); } catch (Exception ignored) { }   // 1.2.0: как у INCY, часы
        String rh = raw(h, "routing");             // 1.2.0: заголовок по INCY — ссылка incy://, happ://, ://routing/… или голый base64
        if (!rh.isEmpty()) { Routing.Res pr = Routing.rimport(rh); if (pr.v != null) s.put("routing", pr.v); }
        synchronized (this) {
            JSONArray keep = new JSONArray();
            for (int i = 0; i < srvs.length(); i++) if (!s.getString("id").equals(srvs.getJSONObject(i).optString("sub"))) keep.put(srvs.get(i));
            for (int i = 0; i < list.length(); i++) keep.put(list.get(i));
            srvs = keep;
        }
        s.put("count", list.length()).put("updated", System.currentTimeMillis()).put("error", ""); save();
        return null;
    }
    static String raw(Map<String, List<String>> h, String k) {
        for (Map.Entry<String, List<String>> e : h.entrySet()) if (e.getKey() != null && e.getKey().equalsIgnoreCase(k) && !e.getValue().isEmpty()) return String.valueOf(e.getValue().get(0));
        return "";
    }
    static String hdr(Map<String, List<String>> h, String k) {
        for (Map.Entry<String, List<String>> e : h.entrySet())
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(k) && !e.getValue().isEmpty()) {
                String v = e.getValue().get(0).trim();
                if (v.startsWith("base64:")) try { v = new String(b64(v.substring(7)), StandardCharsets.UTF_8); } catch (Exception ignored) { }
                return v;
            }
        return "";
    }
    /** 12.12: удалить один свой сервер (из подписки сервер не удаляется — вернётся при обновлении) */
    public synchronized void removeSrv(String k) throws JSONException {
        JSONArray b = new JSONArray();
        for (int i = 0; i < srvs.length(); i++) { JSONObject s = srvs.getJSONObject(i); if (!(MANUAL.equals(s.optString("sub")) && key(s).equals(k))) b.put(s); }
        srvs = b; JSONObject m = sub(MANUAL); if (m != null) m.put("count", names(MANUAL).size()); save();
    }
    public synchronized void remove(String id) throws JSONException {
        JSONArray a = new JSONArray(), b = new JSONArray();
        for (int i = 0; i < subs.length(); i++) if (!id.equals(subs.getJSONObject(i).optString("id"))) a.put(subs.get(i));
        for (int i = 0; i < srvs.length(); i++) if (!id.equals(srvs.getJSONObject(i).optString("sub"))) b.put(srvs.get(i));
        subs = a; srvs = b; save();
    }

    // ---------- разбор ----------
    static JSONArray parse(String sub, String body) {
        JSONArray out = new JSONArray(); body = body == null ? "" : body.trim();
        if (body.startsWith("\uFEFF")) body = body.substring(1);
        Set<String> have = new HashSet<>();
        try {
            if (body.startsWith("[") || body.startsWith("{")) {
                JSONArray arr = body.startsWith("[") ? new JSONArray(body) : new JSONArray().put(new JSONObject(body));
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject c = arr.optJSONObject(i); if (c == null || !c.has("outbounds")) continue;
                    String nm = uniq(c.optString("remarks", "Сервер " + (out.length() + 1)), have); have.add(nm);
                    JSONObject s = new JSONObject().put("sub", sub).put("name", nm).put("json", c).put("kind", kind(c));
                    entry(c, s); out.put(s);
                }
                return out;
            }
            String text = body;
            if (!body.contains("://")) text = new String(b64(body), StandardCharsets.UTF_8);
            for (String l : text.split("\\r?\\n")) {
                l = l.trim(); if (!LINK.matcher(l).matches()) continue;
                try {
                    String[] nm = new String[1]; JSONObject ob = outbound(l, nm);
                    JSONObject c = new JSONObject().put("outbounds", new JSONArray().put(ob));
                    String n = uniq(nm[0].isEmpty() ? "Сервер" : nm[0], have); have.add(n);
                    JSONObject s = new JSONObject().put("sub", sub).put("name", n).put("link", l).put("kind", kind(c));
                    entry(c, s); out.put(s);
                } catch (Exception ignored) { }
            }
        } catch (Exception ignored) { }
        return out;
    }
    static void entry(JSONObject c, JSONObject s) throws JSONException {
        JSONArray o = c.optJSONArray("outbounds");
        for (int i = 0; o != null && i < o.length(); i++) {
            JSONObject st = o.optJSONObject(i) == null ? null : o.getJSONObject(i).optJSONObject("settings"); if (st == null) continue;
            JSONArray v = st.optJSONArray("vnext"); if (v == null) v = st.optJSONArray("servers");
            JSONObject a = v != null && v.length() > 0 ? v.optJSONObject(0) : st;
            if (a != null && !a.optString("address").isEmpty()) { s.put("host", a.optString("address")).put("port", a.optInt("port", 443)); return; }
        }
        s.put("host", "").put("port", 0);
    }
    static String kind(JSONObject c) {
        JSONArray o = c.optJSONArray("outbounds"); JSONObject x = null;
        for (int i = 0; o != null && i < o.length(); i++) { JSONObject y = o.optJSONObject(i); if (y == null) continue; String p = y.optString("protocol"); if (!p.equals("freedom") && !p.equals("blackhole") && !p.equals("dns")) { x = y; break; } }
        if (x == null) return "";
        String p = x.optString("protocol"); JSONObject ss = x.optJSONObject("streamSettings"); if (ss == null) ss = new JSONObject();
        String n = p.equals("vless") ? "VLESS" : p.equals("vmess") ? "VMess" : p.equals("trojan") ? "Trojan" : p.equals("shadowsocks") ? "Shadowsocks" : p.equals("hysteria") ? "Hysteria 2" : p;
        if (!p.equals("hysteria") && ss.optString("security").equals("reality")) n += " Reality"; else if (!p.equals("hysteria") && ss.optString("security").equals("tls")) n += " TLS";
        String net = ss.optString("network");
        if (!net.isEmpty() && !net.equals("tcp") && !net.equals("raw") && !net.equals("hysteria")) n += " · " + net;
        return n;
    }

    static JSONObject outbound(String link, String[] name) throws Exception {
        name[0] = "";
        int hash = link.indexOf('#');
        if (hash >= 0) { name[0] = URLDecoder.decode(link.substring(hash + 1).replace("+", "%20"), "UTF-8").trim(); link = link.substring(0, hash); }
        Matcher m = Pattern.compile("^([a-zA-Z0-9]+)://(.*)$", Pattern.DOTALL).matcher(link); if (!m.matches()) throw new Exception("не ссылка");
        String sch = m.group(1).toLowerCase(), rest = m.group(2);
        if (sch.equals("vmess")) {
            JSONObject v = new JSONObject(new String(b64(rest), StandardCharsets.UTF_8));
            if (name[0].isEmpty()) name[0] = v.optString("ps");
            Map<String, String> q = new HashMap<>();
            q.put("type", v.optString("net")); q.put("headerType", v.optString("type")); q.put("host", v.optString("host")); q.put("path", v.optString("path"));
            q.put("security", v.optString("tls")); q.put("sni", v.optString("sni")); q.put("alpn", v.optString("alpn")); q.put("fp", v.optString("fp"));
            if ("grpc".equals(q.get("type"))) q.put("serviceName", v.optString("path"));
            JSONObject u = new JSONObject().put("id", v.optString("id")).put("alterId", v.optInt("aid", 0)).put("security", v.optString("scy", "auto").isEmpty() ? "auto" : v.optString("scy", "auto"));
            return new JSONObject().put("protocol", "vmess").put("settings", new JSONObject().put("vnext", new JSONArray().put(new JSONObject().put("address", v.optString("add")).put("port", port(v.optString("port"))).put("users", new JSONArray().put(u))))).put("streamSettings", stream(q, "none"));
        }
        String query = ""; int qi = rest.indexOf('?'); if (qi >= 0) { query = rest.substring(qi + 1); rest = rest.substring(0, qi); }
        while (rest.endsWith("/")) rest = rest.substring(0, rest.length() - 1);
        String user = ""; int at = rest.lastIndexOf('@');
        if (at >= 0) { user = URLDecoder.decode(rest.substring(0, at).replace("+", "%2B"), "UTF-8"); rest = rest.substring(at + 1); }
        else if (sch.equals("ss")) { String dec = new String(b64(rest), StandardCharsets.UTF_8); at = dec.lastIndexOf('@'); user = dec.substring(0, at); rest = dec.substring(at + 1); }
        String host; int port;
        if (rest.startsWith("[")) { int e = rest.indexOf(']'); host = rest.substring(1, e); port = port(rest.substring(e + 1).replaceFirst("^:", "")); }
        else { int c = rest.lastIndexOf(':'); host = c >= 0 ? rest.substring(0, c) : rest; port = c >= 0 ? port(rest.substring(c + 1)) : 443; }
        Map<String, String> q = query(query);
        if (name[0].isEmpty()) name[0] = host;
        switch (sch) {
            case "vless": {
                JSONObject u = new JSONObject().put("id", user).put("encryption", q.containsKey("encryption") && !q.get("encryption").isEmpty() ? q.get("encryption") : "none");
                if (q.containsKey("flow") && !q.get("flow").isEmpty()) u.put("flow", q.get("flow"));
                return new JSONObject().put("protocol", "vless").put("settings", new JSONObject().put("vnext", new JSONArray().put(new JSONObject().put("address", host).put("port", port).put("users", new JSONArray().put(u))))).put("streamSettings", stream(q, "none"));
            }
            case "trojan":
                return new JSONObject().put("protocol", "trojan").put("settings", new JSONObject().put("servers", new JSONArray().put(new JSONObject().put("address", host).put("port", port).put("password", user)))).put("streamSettings", stream(q, "tls"));
            case "ss": {
                String mp = user.contains(":") ? user : new String(b64(user), StandardCharsets.UTF_8); int ci = mp.indexOf(':');
                return new JSONObject().put("protocol", "shadowsocks").put("settings", new JSONObject().put("servers", new JSONArray().put(new JSONObject().put("address", host).put("port", port).put("method", mp.substring(0, ci)).put("password", mp.substring(ci + 1))))).put("streamSettings", stream(q, "none"));
            }
            case "hysteria2": case "hy2": {
                JSONObject tls = new JSONObject().put("serverName", q.getOrDefault("sni", host)).put("alpn", new JSONArray().put("h3"));
                if ("1".equals(q.get("insecure"))) tls.put("allowInsecure", true);
                if (q.containsKey("pinSHA256")) tls.put("pinnedPeerCertSha256", q.get("pinSHA256"));
                JSONObject st = new JSONObject().put("network", "hysteria").put("security", "tls").put("tlsSettings", tls).put("hysteriaSettings", new JSONObject().put("version", 2).put("auth", user));
                if ("salamander".equals(q.get("obfs"))) st.put("finalmask", new JSONObject().put("udp", new JSONArray().put(new JSONObject().put("type", "salamander").put("settings", new JSONObject().put("password", q.getOrDefault("obfs-password", ""))))));
                return new JSONObject().put("protocol", "hysteria").put("settings", new JSONObject().put("address", host).put("port", port).put("version", 2)).put("streamSettings", st);
            }
        }
        throw new Exception("протокол не поддерживается: " + sch);
    }
    static JSONObject stream(Map<String, String> q, String dsec) throws JSONException {
        String net = q.getOrDefault("type", "tcp"); if (net.isEmpty()) net = "tcp"; if (net.equals("splithttp")) net = "xhttp";
        String sec = q.getOrDefault("security", dsec); if (sec.isEmpty()) sec = dsec;
        String path = q.getOrDefault("path", ""), host = q.getOrDefault("host", "");
        JSONObject s = new JSONObject().put("network", net).put("security", sec);
        switch (net) {
            case "tcp": case "raw":
                if ("http".equals(q.get("headerType")))
                    s.put("tcpSettings", new JSONObject().put("header", new JSONObject().put("type", "http").put("request", new JSONObject().put("path", new JSONArray().put(path.isEmpty() ? "/" : path)).put("headers", new JSONObject().put("Host", new JSONArray().put(host))))));
                break;
            case "ws": s.put("wsSettings", new JSONObject().put("path", path.isEmpty() ? "/" : path).put("host", host)); break;
            case "httpupgrade": s.put("httpupgradeSettings", new JSONObject().put("path", path.isEmpty() ? "/" : path).put("host", host)); break;
            case "grpc": {
                JSONObject g = new JSONObject().put("serviceName", q.getOrDefault("serviceName", "")).put("multiMode", "multi".equals(q.get("mode")));
                if (q.containsKey("authority")) g.put("authority", q.get("authority"));
                s.put("grpcSettings", g); break;
            }
            case "xhttp": {
                JSONObject x = new JSONObject().put("path", path.isEmpty() ? "/" : path).put("mode", q.getOrDefault("mode", "auto").isEmpty() ? "auto" : q.getOrDefault("mode", "auto"));
                if (!host.isEmpty()) x.put("host", host);
                if (q.containsKey("extra")) try { x.put("extra", new JSONObject(q.get("extra"))); } catch (JSONException ignored) { }
                s.put("xhttpSettings", x); break;
            }
            case "kcp": case "mkcp":
                s.put("network", "kcp").put("kcpSettings", new JSONObject().put("header", new JSONObject().put("type", q.getOrDefault("headerType", "none"))).put("seed", q.getOrDefault("seed", ""))); break;
        }
        if (sec.equals("tls")) {
            JSONObject t = new JSONObject().put("serverName", q.getOrDefault("sni", host)).put("fingerprint", q.getOrDefault("fp", "chrome").isEmpty() ? "chrome" : q.getOrDefault("fp", "chrome"));
            if (q.containsKey("alpn") && !q.get("alpn").isEmpty()) { JSONArray a = new JSONArray(); for (String x : q.get("alpn").split(",")) a.put(x); t.put("alpn", a); }
            if ("1".equals(q.get("allowInsecure")) || "1".equals(q.get("insecure"))) t.put("allowInsecure", true);
            if (q.containsKey("pcs")) t.put("pinnedPeerCertSha256", q.get("pcs"));
            if (q.containsKey("ech")) t.put("echConfigList", q.get("ech"));
            s.put("tlsSettings", t);
        } else if (sec.equals("reality")) {
            JSONObject t = new JSONObject().put("serverName", q.getOrDefault("sni", "")).put("fingerprint", q.getOrDefault("fp", "chrome").isEmpty() ? "chrome" : q.getOrDefault("fp", "chrome"))
                    .put("publicKey", q.getOrDefault("pbk", "")).put("shortId", q.getOrDefault("sid", ""));
            if (q.containsKey("spx")) t.put("spiderX", q.get("spx"));
            if (q.containsKey("pqv")) t.put("mldsa65Verify", q.get("pqv"));
            s.put("realitySettings", t);
        }
        return s;
    }
    static Map<String, String> query(String q) throws Exception {
        Map<String, String> d = new HashMap<>();
        for (String p : q.split("&")) {
            if (p.isEmpty()) continue; int e = p.indexOf('=');
            d.put(URLDecoder.decode(e >= 0 ? p.substring(0, e) : p, "UTF-8"), e >= 0 ? URLDecoder.decode(p.substring(e + 1).replace("+", "%2B"), "UTF-8") : "");
        }
        return d;
    }
    static int port(String s) { try { return Integer.parseInt(s.trim()); } catch (Exception e) { return 443; } }

    // ---------- конфиг ----------
    static JSONObject rule(String t, JSONArray dom, JSONArray ip) throws JSONException {
        JSONObject r = new JSONObject().put("type", "field");
        if (dom != null) r.put("domain", dom); if (ip != null) r.put("ip", ip);
        r.put(t.startsWith("b:") ? "balancerTag" : "outboundTag", t.substring(2));
        return r;
    }
    static JSONArray arr(String... a) { JSONArray j = new JSONArray(); for (String x : a) j.put(x); return j; }
    static boolean catchAll(JSONObject r) {
        java.util.Iterator<String> it = r.keys();
        while (it.hasNext()) { String k = it.next(); if (!k.equals("type") && !k.equals("network") && !k.equals("outboundTag") && !k.equals("balancerTag") && !k.equals("ruleTag")) return false; }
        String n = r.optString("network", "tcp,udp").replace(" ", "");
        return (r.has("outboundTag") || r.has("balancerTag")) && (n.equals("tcp,udp") || n.equals("udp,tcp"));
    }
    /** конфиг для ядра: свой вход tun (VPN Android) и SOCKS для проверки. 1.2.0: правила собирает Routing.route — одинаково с ПК (tests/routing/cases.json) */
    public JSONObject build(JSONObject sv) throws Exception { return build(sv, set.optJSONObject("route")); }
    /** профиль подписки сервера: его подписки, иначе первый, где он есть */
    JSONObject subProf(JSONObject sv) {
        JSONObject sb = sv == null ? null : sub(sv.optString("sub")); JSONObject prof = sb != null ? sb.optJSONObject("routing") : null;
        return prof != null ? prof : subRoute();
    }
    /** вход Routing.route для сервера (без правила программ, его добавляет build) */
    JSONObject routeInput(JSONObject sv, JSONObject rs, JSONArray jsonRules, String jsonDs, JSONObject tags) throws JSONException {
        if (rs == null) rs = new JSONObject().put("cur", "sub").put("my", new JSONArray());
        JSONArray ends = new JSONArray();
        for (int i = 0; i < srvs.length(); i++) { JSONObject x = srvs.optJSONObject(i); if (x != null) for (String h : endHosts(x)) ends.put(h); }
        List<String> nr = new ArrayList<>(); for (int i = 0; i < subs.length(); i++) { JSONObject x = subs.optJSONObject(i); if (x != null) Routing.near(x.optString("url"), x.optJSONObject("routing"), nr); }
        JSONObject prof = subProf(sv);
        return new JSONObject().put("near", new JSONArray(nr)).put("cur", rs.opt("cur") == null ? JSONObject.NULL : rs.opt("cur")).put("my", rs.opt("my") == null ? JSONObject.NULL : rs.opt("my"))
                .put("sub", prof == null ? JSONObject.NULL : prof).put("json", sv.has("json")).put("json_rules", jsonRules).put("json_ds", jsonDs)
                .put("own", set.optJSONObject("rules") == null ? new JSONObject() : set.optJSONObject("rules")).put("ends", ends).put("tags", tags);
    }
    JSONObject build(JSONObject sv, JSONObject rs) throws Exception {
        JSONObject c; String proxy; JSONArray rules = new JSONArray();
        if (sv.has("json")) {
            c = new JSONObject(sv.getJSONObject("json").toString()); c.remove("meta"); c.remove("remarks");
            JSONObject rt = c.optJSONObject("routing"); if (rt == null) c.put("routing", rt = new JSONObject());
            JSONArray cur = rt.optJSONArray("rules"); JSONObject last = null;
            for (int i = 0; cur != null && i < cur.length(); i++) { JSONObject r = cur.optJSONObject(i); if (r == null || r.has("inboundTag")) continue; rules.put(r); if (catchAll(r)) last = r; }
            String first = "proxy"; JSONArray o = c.getJSONArray("outbounds");
            for (int i = 0; i < o.length(); i++) { String p = o.getJSONObject(i).optString("protocol"); if (!p.equals("freedom") && !p.equals("blackhole") && !p.equals("dns")) { first = o.getJSONObject(i).optString("tag", "proxy"); break; } }
            proxy = last != null ? (last.has("balancerTag") ? "b:" + last.getString("balancerTag") : "o:" + last.getString("outboundTag")) : "o:" + first;
        } else {
            String[] nm = new String[1]; JSONObject ob = outbound(sv.getString("link"), nm); ob.put("tag", "proxy");
            c = new JSONObject().put("outbounds", new JSONArray().put(ob)).put("routing", new JSONObject());
            proxy = "o:proxy";
        }
        JSONArray outs = c.getJSONArray("outbounds");
        String direct = tag(outs, "freedom", "direct"), block = tag(outs, "blackhole", "block");
        if (!hasTag(outs, direct)) outs.put(new JSONObject().put("tag", direct).put("protocol", "freedom"));
        if (!hasTag(outs, block)) outs.put(new JSONObject().put("tag", block).put("protocol", "blackhole"));
        String dnsOut = null; for (int i = 0; i < outs.length() && dnsOut == null; i++) if (outs.getJSONObject(i).optString("protocol").equals("dns")) dnsOut = outs.getJSONObject(i).optString("tag", "dns-out");
        if (dnsOut == null) { dnsOut = "dns-out"; outs.put(new JSONObject().put("tag", dnsOut).put("protocol", "dns")); }
        JSONObject rt = c.getJSONObject("routing");
        JSONObject in = routeInput(sv, rs, rules, rt.optString("domainStrategy"), new JSONObject().put("proxy", proxy).put("direct", direct).put("block", block).put("dns", dnsOut));
        // 11.12, 1.1.10: программы, которым нужен сервер (KNOWN без выключенных в «Программы») — место платформы после своих списков
        java.util.Set<String> off = new java.util.HashSet<>(), seen = new java.util.LinkedHashSet<>(); JSONArray po = set.optJSONArray("poff");
        for (int i = 0; po != null && i < po.length(); i++) off.add(po.optString(i));
        for (String[] k : KNOWN) if (!off.contains(k[0])) for (String d : k[1].split(",")) seen.add(d);
        JSONArray apps = new JSONArray(); if (!seen.isEmpty()) apps.put(rule(proxy, arr(seen.toArray(new String[0])), null));
        in.put("apps", apps);
        JSONObject r = Routing.route(in);
        JSONArray all = new JSONArray().put(new JSONObject().put("type", "field").put("inboundTag", arr("tun-in")).put("port", "53").put("outboundTag", dnsOut));
        JSONArray rr = r.getJSONArray("rules"); for (int i = 0; i < rr.length(); i++) all.put(rr.get(i));
        rt.put("rules", all);
        rt.put("domainStrategy", r.getString("domainStrategy"));
        if (r.opt("dns") instanceof JSONObject) c.put("dns", r.getJSONObject("dns"));
        JSONObject sn = new JSONObject().put("enabled", true).put("destOverride", arr("http", "tls", "quic")).put("routeOnly", true);
        c.put("inbounds", new JSONArray()
                .put(new JSONObject().put("tag", "tun-in").put("protocol", "tun").put("settings", new JSONObject().put("name", "xray0").put("MTU", 1500)).put("sniffing", sn))
                .put(new JSONObject().put("tag", "socks-in").put("protocol", "socks").put("listen", "127.0.0.1").put("port", SOCKS).put("settings", new JSONObject().put("udp", false).put("auth", "password").put("accounts", new JSONArray().put(new JSONObject().put("user", SU).put("pass", SP)))).put("sniffing", sn)));
        // 1.2.0: ядро пишет в файлы; «Подробно на час» — debug и журнал соединений
        JSONObject bo = c.optJSONObject("burstObservatory"), pc = bo == null ? null : bo.optJSONObject("pingConfig");
        if (pc != null) pc.put("interval", "10m");      // 1.4.0 (T-82): на телефоне проверки серверов раз в 10 минут, а не в минуту; связь при включённом экране проверяет Keep
        boolean v = logvOn();
        c.put("log", new JSONObject().put("loglevel", v ? "debug" : "warning").put("error", new File(dir, "xray.log").getAbsolutePath()).put("access", v ? new File(dir, "access.log").getAbsolutePath() : "none"));
        // счётчики трафика для скорости на главном экране (queryAllOutboundTrafficStats)
        c.put("stats", new JSONObject()).put("policy", new JSONObject().put("system", new JSONObject().put("statsOutboundUplink", true).put("statsOutboundDownlink", true)));
        Set<String> sk = new HashSet<>(); for (int i = 0; i < outs.length(); i++) { JSONObject o = outs.getJSONObject(i); String pr = o.optString("protocol"); if (pr.equals("freedom") || pr.equals("blackhole") || pr.equals("dns")) sk.add(o.optString("tag")); }
        skip = sk;
        return c;
    }
    static final JSONObject ALL = new JSONObject();
    static { try { ALL.put("cur", "all").put("my", new JSONArray()); } catch (JSONException ignored) { } }

    // ---------- базы профиля (1.2.0, как geo_dir/geo_fetch эталона и FetchGeo Windows) ----------
    static final long GEO_MAX = 30L << 20;
    /** профиль, по которому идут правила выбранного (или данного) сервера: из него берутся адреса баз */
    public JSONObject curProf(JSONObject sv) {
        if (sv == null) sv = server(set.optString("line"));
        JSONObject rs = set.optJSONObject("route"); if (rs == null) rs = new JSONObject();
        try {
            JSONObject prof = subProf(sv);
            return Routing.pickProfile(new JSONObject().put("cur", rs.opt("cur") == null ? JSONObject.NULL : rs.opt("cur")).put("my", rs.opt("my") == null ? JSONObject.NULL : rs.opt("my"))
                    .put("sub", prof == null ? JSONObject.NULL : prof).put("json", sv != null && sv.has("json")));
        } catch (JSONException e) { return null; }
    }
    /** своя папка баз профиля geo/<8 знаков sha256(gi+"\n"+gs)> или null, если у профиля нет обоих адресов */
    File geoDir(JSONObject p) {
        String gi = Routing.rdoh(Routing.rstr(p, "Geoipurl")), gs = Routing.rdoh(Routing.rstr(p, "Geositeurl"));
        return gi.isEmpty() || gs.isEmpty() ? null : new File(new File(dir, "geo"), sha(gi + "\n" + gs).substring(0, 8));
    }
    /** папка, где ядро ищет geoip.dat и geosite.dat: базы профиля, если обе скачаны, иначе встроенные (filesDir) */
    public String assetDir(JSONObject sv) {
        File d = geoDir(curProf(sv));
        return d != null && new File(d, "geoip.dat").exists() && new File(d, "geosite.dat").exists() ? d.getAbsolutePath() : dir.getAbsolutePath();
    }
    /** для экрана: есть ли у профиля свои адреса баз и когда скачаны (мс, 0 — встроенные) */
    public JSONObject geoInfo() {
        try { File d = geoDir(curProf(null)); File f = d == null ? null : new File(d, "geosite.dat");
            return new JSONObject().put("own", d != null).put("t", f != null && f.exists() ? f.lastModified() : 0); }
        catch (Exception e) { try { return new JSONObject().put("own", false).put("t", 0); } catch (JSONException x) { return new JSONObject(); } }
    }
    /** скачать базы профиля, если их нет или они старше интервала (routing-geo-update-interval подписки, иначе 72 ч); null — ничего не делали или успех.
     *  Через подключение, если оно есть (сама программа идёт мимо туннеля — через SOCKS ядра). Скачивается рядом (.new) и подменяется, при ошибке остаются прежние */
    public String geoFetch(JSONObject p, boolean force) {
        File d = geoDir(p); if (d == null) return null;
        String gi = Routing.rdoh(Routing.rstr(p, "Geoipurl")), gs = Routing.rdoh(Routing.rstr(p, "Geositeurl"));
        long hours = 72;
        for (int i = 0; i < subs.length(); i++) { JSONObject x = subs.optJSONObject(i); long g = x == null ? 0 : x.optLong("geoh", 0);
            if (x != null && 0 < g && g <= 8760 && Routing.same(x.opt("routing"), p)) { hours = g; break; } }
        d.mkdirs(); boolean got = false;
        for (String[] un : new String[][]{{gi, "geoip.dat"}, {gs, "geosite.dat"}}) {
            File f = new File(d, un[1]), t = new File(d, un[1] + ".new");
            if (!force && f.exists() && System.currentTimeMillis() - f.lastModified() < hours * 3600_000L) continue;
            try {
                try (OutputStream o = new FileOutputStream(t)) { if (NcVpn.on) socksGet(un[0], GEO_MAX, o, 5); else directGet(un[0], GEO_MAX, o); }
                if (t.length() < 1000 || t.length() > GEO_MAX) { t.delete(); return "база " + un[1] + ": неверный размер"; }
                if (!t.renameTo(f)) { t.delete(); return "база " + un[1] + ": не удалось сохранить"; }
                got = true;
            } catch (Exception e) { t.delete(); return "база " + un[1] + ": " + e.getMessage(); }
        }
        if (got) note("базы списков обновлены");
        return null;
    }
    static void directGet(String u, long max, OutputStream o) throws Exception {
        HttpURLConnection q = (HttpURLConnection) new URL(u).openConnection(Proxy.NO_PROXY);
        q.setConnectTimeout(20000); q.setReadTimeout(60000); q.setRequestProperty("User-Agent", "NiiiiiiConnect/" + VER);
        if (q.getResponseCode() != 200) throw new Exception("ответ " + q.getResponseCode());
        try (InputStream in = q.getInputStream()) { copy(in, o, max); }
    }
    static void copy(InputStream in, OutputStream o, long max) throws Exception {
        byte[] b = new byte[65536]; int n; long all = 0;
        while ((n = in.read(b)) > 0) { all += n; if (all > max) throw new Exception("неверный размер"); o.write(b, 0, n); }
    }
    /** GET по https через SOCKS ядра с паролем (как viaSocks), с переадресациями; тело — Content-Length, chunked или до закрытия */
    static void socksGet(String u, long max, OutputStream o, int hops) throws Exception {
        URL url = new URL(u); if (!"https".equals(url.getProtocol())) throw new Exception("только https");
        String host = url.getHost(); int port = url.getPort() > 0 ? url.getPort() : 443; String path = url.getFile().isEmpty() ? "/" : url.getFile();
        try (Socket s = socks(host, port, 20000)) {
            s.setSoTimeout(60000);
            try (SSLSocket ss = tls(s, host, port)) {
                ss.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: NiiiiiiConnect/" + VER + "\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                InputStream in = new java.io.BufferedInputStream(ss.getInputStream());
                String st = line(in); Matcher m = Pattern.compile("^HTTP/1\\.[01] ([0-9]{3})").matcher(st); if (!m.find()) throw new Exception("ответ не HTTP");
                int code = Integer.parseInt(m.group(1)); Map<String, String> h = new HashMap<>();
                for (String l; !(l = line(in)).isEmpty(); ) { int c = l.indexOf(':'); if (c > 0) h.put(l.substring(0, c).trim().toLowerCase(java.util.Locale.ROOT), l.substring(c + 1).trim()); }
                if (code >= 300 && code < 400 && h.containsKey("location")) { if (hops <= 0) throw new Exception("много переадресаций"); socksGet(new URL(url, h.get("location")).toString(), max, o, hops - 1); return; }
                if (code != 200) throw new Exception("ответ " + code);
                if ("chunked".equalsIgnoreCase(h.get("transfer-encoding"))) {
                    long all = 0;
                    while (true) {
                        String z = line(in); int sc = z.indexOf(';'); long n = Long.parseLong((sc >= 0 ? z.substring(0, sc) : z).trim(), 16); if (n == 0) break;
                        all += n; if (all > max) throw new Exception("неверный размер");
                        byte[] b = new byte[(int) Math.min(65536, n)]; for (long left = n; left > 0; ) { int k = in.read(b, 0, (int) Math.min(b.length, left)); if (k < 0) throw new Exception("обрыв"); o.write(b, 0, k); left -= k; }
                        line(in);
                    }
                } else if (h.containsKey("content-length")) {
                    long n = Long.parseLong(h.get("content-length")); if (n > max) throw new Exception("неверный размер");
                    byte[] b = new byte[65536]; for (long left = n; left > 0; ) { int k = in.read(b, 0, (int) Math.min(b.length, left)); if (k < 0) throw new Exception("обрыв"); o.write(b, 0, k); left -= k; }
                } else copy(in, o, max);
            }
        }
    }
    static String line(InputStream in) throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream(); int c;
        while ((c = in.read()) >= 0 && c != '\n') { if (b.size() > 16384) throw new Exception("длинная строка"); b.write(c); }
        if (c < 0 && b.size() == 0) throw new Exception("обрыв");
        String s = new String(b.toByteArray(), StandardCharsets.ISO_8859_1); return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }
    static String tag(JSONArray outs, String proto, String def) {
        for (int i = 0; i < outs.length(); i++) { JSONObject o = outs.optJSONObject(i); if (o != null && proto.equals(o.optString("protocol"))) return o.optString("tag", def).isEmpty() ? def : o.optString("tag", def); }
        return def;
    }
    static boolean hasTag(JSONArray outs, String t) { for (int i = 0; i < outs.length(); i++) if (t.equals(outs.optJSONObject(i).optString("tag"))) return true; return false; }

    // ---------- пинг и проверка ----------
    /** 13.12 (владелец: «должен брать пинг текущего сервера»): все входы сервера из JSON (у Niiiiii VPS — МСК и НСК); пинг сервера — лучший из них */
    static List<String> ends(JSONObject s) { return ends(s, false); }
    /** только адреса входов (без порта, IPv6 без скобок) — для правила «входы напрямую» и вырезания из журнала */
    static List<String> endHosts(JSONObject s) {
        List<String> r = new ArrayList<>();
        for (String e : ends(s)) { int q = e.lastIndexOf(':'); String h = q > 0 ? e.substring(0, q) : e; if (!h.isEmpty() && !r.contains(h)) r.add(h); }
        return r;
    }
    // 13.12: пинг (tcp) — без входов Hysteria/WireGuard/TUIC и kcp/quic: они на UDP, а TCP-стук на их порт (8443) защита входа (vpn_guard «many ports») считает сканированием и банит адрес на час
    static List<String> ends(JSONObject s, boolean tcp) {
        List<String> r = new ArrayList<>(); JSONObject j = s.optJSONObject("json"); JSONArray ob = j == null ? null : j.optJSONArray("outbounds");
        for (int i = 0; ob != null && i < ob.length(); i++) {
            JSONObject o = ob.optJSONObject(i); if (o == null) continue; String pr = o.optString("protocol");
            if (pr.equals("freedom") || pr.equals("blackhole") || pr.equals("dns") || pr.equals("loopback")) continue;
            JSONObject ss0 = o.optJSONObject("streamSettings"); String nw = ss0 == null ? "" : ss0.optString("network");
            if (tcp && (pr.equals("hysteria") || pr.equals("hysteria2") || pr.equals("wireguard") || pr.equals("tuic") || nw.equals("kcp") || nw.equals("quic") || nw.equals("hysteria"))) continue;
            JSONObject st = o.optJSONObject("settings"); if (st == null) continue; List<JSONObject> vs = new ArrayList<>();
            for (String k : new String[]{"vnext", "servers"}) { JSONArray a = st.optJSONArray(k); for (int q = 0; a != null && q < a.length(); q++) if (a.optJSONObject(q) != null) vs.add(a.optJSONObject(q)); }
            if (vs.isEmpty()) vs.add(st);
            for (JSONObject v : vs) { String ad = v.optString("address"); if (ad.isEmpty()) continue; String e = ad + ":" + v.optInt("port", 443); if (!r.contains(e)) r.add(e); }
        }
        if (r.isEmpty() && !s.optString("host").isEmpty()) r.add(s.optString("host") + ":" + (tcp && s.optString("kind").toLowerCase().matches(".*(hysteria|tuic|wireguard).*") ? 443 : s.optInt("port")));     // UDP-сервер: стук на 443
        return r;
    }
    volatile boolean pinged;       // первый замер закончен; до него в окне «…», а не «нет связи» (21.12)
    public void pingAll() {
        Map<String, List<String>> by = new HashMap<>(); final Map<String, Integer> res = new java.util.concurrent.ConcurrentHashMap<>(); Map<String, List<String>> hosts = new HashMap<>();
        for (int i = 0; i < srvs.length(); i++) { JSONObject s = srvs.optJSONObject(i); List<String> e = ends(s, true); by.put(key(s), e); for (String hp : e) if (!hosts.containsKey(hp)) hosts.put(hp, new ArrayList<String>()); }
        List<Thread> th = new ArrayList<>();
        for (final Map.Entry<String, List<String>> e : hosts.entrySet()) {
            Thread t = new Thread(() -> {
                String hp = e.getKey(); int c = hp.lastIndexOf(':'); Integer best = null;
                for (int k = 0; k < 2 && c > 0; k++) { Integer v = tcp(hp.substring(0, c), Integer.parseInt(hp.substring(c + 1))); if (v != null && (best == null || v < best)) best = v; }
                if (best != null) res.put(hp, best);
            });
            t.start(); th.add(t);
        }
        for (Thread t : th) try { t.join(8000); } catch (InterruptedException ignored) { }
        for (Map.Entry<String, List<String>> b : by.entrySet()) { Long ra = realAt.get(b.getKey()); if (ra != null && System.currentTimeMillis() - ra < 600000) continue; Integer m = null; for (String hp : b.getValue()) { Integer v = res.get(hp); if (v != null && (m == null || v < m)) m = v; } if (m == null) pings.remove(b.getKey()); else pings.put(b.getKey(), m); }
        pinged = true;
    }
    /** 13.12 (владелец выбрал «Реальная задержка»): за сколько мс через сервер открывается gstatic generate_204 — libv2ray
     *  поднимает временное ядро без входов (конфиг «Весь трафик»); приложение само идёт мимо VPN, так что меряется настоящая сеть */
    static boolean env;
    public void delayAll() {
        synchronized (Core.class) { if (!env || !NcVpn.on) { try { libv2ray.Libv2ray.initCoreEnv(assetDir(null), ""); } catch (Throwable ignored) { } env = true; } }   // 1.2.0: базы профиля
        final java.util.concurrent.Semaphore gate = new java.util.concurrent.Semaphore(4); List<Thread> th = new ArrayList<>();
        for (int i = 0; i < srvs.length(); i++) {
            final JSONObject s = srvs.optJSONObject(i); if (s == null) continue; final String k = key(s);
            Thread t = new Thread(() -> {
                try { gate.acquire(); } catch (InterruptedException e) { return; }
                try {
                    JSONObject c = build(s, ALL);      // как эталон: профиль «Весь трафик» c.remove("inbounds"); c.remove("api"); c.remove("stats"); c.remove("policy");
                    c.put("log", new JSONObject().put("loglevel", "none"));
                    JSONObject rt = c.optJSONObject("routing"); JSONArray rr = rt != null ? rt.optJSONArray("rules") : null, keep = new JSONArray();
                    for (int j = 0; rr != null && j < rr.length(); j++) if (!rr.getJSONObject(j).has("inboundTag")) keep.put(rr.getJSONObject(j));
                    if (rt != null) rt.put("rules", keep);
                    Integer best = null;
                    for (JSONObject one : firsts(c)) for (int j = 0; j < 2; j++) {
                        long v = -1; try { v = libv2ray.Libv2ray.measureOutboundDelay(one.toString(), "https://www.gstatic.com/generate_204"); } catch (Throwable ignored) { }
                        if (v <= 0) break;                               // не ответил — второй раз 12 с не ждать
                        if (best == null || v < best) best = (int) v;
                    }
                    if (best == null) pings.remove(k); else pings.put(k, best);
                } catch (Throwable e) { pings.remove(k); }
                finally { realAt.put(k, System.currentTimeMillis()); gate.release(); }
            });
            t.start(); th.add(t);
        }
        for (Thread t : th) try { t.join(40000); } catch (InterruptedException ignored) { }
    }
    /** 21.12: libv2ray меряет только первый исходящий и не знает балансировщика. У серверов с авто-выбором входа
     *  пробуем каждый вход первым (не больше шести) и берём лучший — как сделает само подключение */
    static List<JSONObject> firsts(JSONObject c) throws Exception {
        List<JSONObject> r = new ArrayList<>(); JSONArray ob = c.optJSONArray("outbounds"); JSONObject rt = c.optJSONObject("routing");
        if (ob == null || rt == null || rt.optJSONArray("balancers") == null || rt.optJSONArray("balancers").length() == 0) { r.add(c); return r; }
        for (int i = 0; i < ob.length() && r.size() < 6; i++) {
            if (ob.getJSONObject(i).optString("protocol").matches("freedom|blackhole|dns|loopback")) continue;
            JSONArray n = new JSONArray().put(ob.get(i)); for (int j = 0; j < ob.length(); j++) if (j != i) n.put(ob.get(j));
            r.add(new JSONObject(c.toString()).put("outbounds", n));
        }
        if (r.isEmpty()) r.add(c); return r;
    }
    static Integer tcp(String host, int port) {
        if (host.isEmpty()) return null;
        try (Socket s = new Socket()) { long a = System.nanoTime(); s.connect(new InetSocketAddress(host, port), 2500); return (int) ((System.nanoTime() - a) / 1000000); }
        catch (Exception e) { return null; }
    }
    /** страна выхода через SOCKS ядра (само приложение идёт мимо VPN).
     *  Два адреса: заблокированный сайт (идёт через выход) и обычный (на входе может уйти напрямую из России) */
    static final String[] BLOCKED_HOSTS = {"chatgpt.com", "x.com"};
    static final String TRACE_HOST = "www.cloudflare.com";
    public JSONObject check(boolean on) throws Exception {
        if (!on) {                                           // без сервера: только страна. 21.12: «Россия · 20000 мс» было временем ожидания сети, а не задержкой
            long a = System.nanoTime();
            HttpURLConnection q = (HttpURLConnection) new URL("https://" + TRACE_HOST + "/cdn-cgi/trace").openConnection(Proxy.NO_PROXY);
            q.setConnectTimeout(3000); q.setReadTimeout(3000); String t;
            try (InputStream in = q.getInputStream()) { t = new String(readAll(in), StandardCharsets.UTF_8); }
            return new JSONObject().put("loc", loc(t)).put("ms", (System.nanoTime() - a) / 1000000).put("off", true);
        }
        String bl = null; long ms = -1;
        for (String h : BLOCKED_HOSTS) {
            try { long a = System.nanoTime(); String t = viaSocks(h); ms = (System.nanoTime() - a) / 1000000; bl = loc(t); break; }
            catch (Exception ignored) { }
        }
        String rest = null; long ms2 = -1;
        try { long a = System.nanoTime(); rest = loc(viaSocks(TRACE_HOST)); ms2 = (System.nanoTime() - a) / 1000000; } catch (Exception ignored) { }
        if (bl == null && rest == null) throw new Exception("нет ответа");
        JSONObject o = new JSONObject();
        if (bl != null) o.put("loc", bl).put("ms", ms); else o.put("loc", rest).put("ms", ms2).put("blocked", "none");
        if (bl != null && rest != null) o.put("rest", rest);
        return o;
    }
    /** 1.4.0: отвечает ли сервер: один короткий запрос через него */
    boolean alive() {
        for (String h : BLOCKED_HOSTS) try { viaSocks(h); return true; } catch (Exception ignored) { }
        JSONObject r = set.optJSONObject("route"); String cur = r == null ? "sub" : r.optString("cur", "sub");
        if (!cur.equals("sub") && !cur.equals("blocked") && !cur.equals("all")) try { viaSocks(TRACE_HOST); return true; } catch (Exception ignored) { }      // в своём профиле эти сайты могут идти мимо сервера
        return false;
    }
    static String loc(String t) { Matcher m = Pattern.compile("loc=(\\w+)").matcher(t); return m.find() ? m.group(1) : "?"; }
    /** SOCKS5 с логином и паролем (в Java нет надёжного способа передать пароль SOCKS), потом TLS с проверкой имени */
    /** соединение через SOCKS ядра (логин и пароль) до host:port */
    static Socket socks(String host, int port, int timeout) throws Exception {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress("127.0.0.1", SOCKS), 5000); s.setSoTimeout(timeout);
            OutputStream o = s.getOutputStream(); DataInputStream i = new DataInputStream(s.getInputStream()); byte[] r = new byte[2];
            o.write(new byte[]{5, 1, 2}); i.readFully(r); if (r[0] != 5 || r[1] != 2) throw new Exception("SOCKS: нет входа по паролю");
            byte[] u = SU.getBytes(StandardCharsets.UTF_8), p = SP.getBytes(StandardCharsets.UTF_8), h = host.getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            b.write(1); b.write(u.length); b.write(u); b.write(p.length); b.write(p); o.write(b.toByteArray());
            i.readFully(r); if (r[1] != 0) throw new Exception("SOCKS: пароль не принят");
            b.reset(); b.write(new byte[]{5, 1, 0, 3}); b.write(h.length); b.write(h); b.write(port >> 8); b.write(port & 255); o.write(b.toByteArray());
            byte[] rep = new byte[4]; i.readFully(rep); if (rep[1] != 0) throw new Exception("SOCKS: сервер не ответил (" + rep[1] + ")");
            i.readFully(new byte[(rep[3] == 1 ? 4 : rep[3] == 4 ? 16 : i.readUnsignedByte()) + 2]);
            return s;
        } catch (Exception e) { try { s.close(); } catch (Exception ignored) { } throw e; }
    }
    /** TLS поверх сокета с проверкой имени */
    static SSLSocket tls(Socket s, String host, int port) throws Exception {
        SSLSocket ss = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(s, host, port, true);
        SSLParameters sp = ss.getSSLParameters(); sp.setEndpointIdentificationAlgorithm("HTTPS"); ss.setSSLParameters(sp);
        ss.startHandshake();
        if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, ss.getSession())) { ss.close(); throw new Exception("TLS: чужой сертификат"); }
        return ss;
    }
    static String viaSocks(String host) throws Exception {
        try (Socket s = socks(host, 443, 10000)) {
            try (SSLSocket ss = tls(s, host, 443)) {
                ss.getOutputStream().write(("GET /cdn-cgi/trace HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: NiiiiiiConnect/" + VER + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                String t = new String(readAll(ss.getInputStream()), StandardCharsets.UTF_8);
                if (!t.startsWith("HTTP/1.1 200") && !t.startsWith("HTTP/1.0 200")) throw new Exception("ответ не 200");
                return t;
            }
        }
    }

    // ---------- мелочи ----------
    static byte[] b64(String s) {
        s = s.trim().replace('-', '+').replace('_', '/').replace("\r", "").replace("\n", "");
        while (s.length() % 4 != 0) s += "=";
        return Base64.decode(s, Base64.DEFAULT);
    }
    static String sha(String s) {
        try { StringBuilder b = new StringBuilder(); for (byte x : MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8))) b.append(String.format("%02x", x)); return b.toString(); }
        catch (Exception e) { return "0000000000"; }
    }
    static String host(String u) { try { return new URL(u).getHost(); } catch (Exception e) { return "Подписка"; } }
    static String uniq(String n, Set<String> have) { if (!have.contains(n)) return n; for (int i = 2; ; i++) if (!have.contains(n + " " + i)) return n + " " + i; }
}
