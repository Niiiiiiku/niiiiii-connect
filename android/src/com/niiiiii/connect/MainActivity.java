package com.niiiiii.connect;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.WebResourceRequest;
import android.net.Uri;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Set;
import java.util.concurrent.ExecutorService;
import libv2ray.CoreController;
import java.util.concurrent.Executors;

/** Окно — тот же ui.html, что на Linux и macOS; вместо запросов к серверу страница зовёт мост NC */
public class MainActivity extends Activity {
    WebView web; Core core; final ExecutorService pool = Executors.newCachedThreadPool(); final Handler ui = new Handler(Looper.getMainLooper());
    String pendingId; boolean wantOn; volatile String deep; volatile JSONArray appsCache;
    // 11.12, 1.1.10: обновление — {ver, ready, busy, err}; APK скачивается сам на Wi‑Fi, ставит человек (так требует Android)
    static final String REPO = "Niiiiiiku/niiiiii-connect"; static volatile JSONObject upd = new JSONObject(); static volatile long updChecked; static volatile String updErr; static volatile boolean subLoop;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        core = Core.get(this);
        getWindow().setStatusBarColor(Color.parseColor("#141219")); getWindow().setNavigationBarColor(Color.parseColor("#141219"));
        web = new WebView(this); web.setBackgroundColor(Color.parseColor("#141219"));
        if (Build.VERSION.SDK_INT >= 35) web.setOnApplyWindowInsetsListener((v, ins) -> {     // Android 15: окно на весь экран — отступы под строку состояния и кнопки
            android.graphics.Insets i = ins.getInsets(android.view.WindowInsets.Type.systemBars() | android.view.WindowInsets.Type.displayCutout());
            v.setPadding(i.left, i.top, i.right, i.bottom); return android.view.WindowInsets.CONSUMED; });
        WebSettings s = web.getSettings(); s.setJavaScriptEnabled(true); s.setAllowFileAccess(false); s.setAllowContentAccess(false);
        // 11.12, аудит: в окне — только своя страница; ссылка наружу открывается в браузере, иначе чужая страница получила бы мост NC
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                Uri u = r.getUrl();
                if ("https".equals(u.getScheme())) try { startActivity(new Intent(Intent.ACTION_VIEW, u)); } catch (Exception ignored) { }
                return true;
            }
            // 12.12 (владелец: «на андроиде тоже подобное было»): Android во сне выгружает отрисовщик страницы — без этого окно оставалось пустым
            @Override public boolean onRenderProcessGone(WebView v, android.webkit.RenderProcessGoneDetail d) { core.note("страница программы выгружена системой — открываю заново"); recreate(); return true; }
        });
        s.setAllowFileAccessFromFileURLs(false); s.setAllowUniversalAccessFromFileURLs(false); s.setGeolocationEnabled(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW); s.setSaveFormData(false);
        web.setWebChromeClient(null);
        web.addJavascriptInterface(new Bridge(), "NC");
        setContentView(web);
        web.loadUrl("file:///android_asset/ui.html");
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
        pool.submit(core::pingAll);
        pool.submit(() -> updCheck(false));
        if (!subLoop) { subLoop = true; new Thread(() -> { while (true) { subAuto(false);
            try { Thread.sleep(600_000L); } catch (InterruptedException e) { return; } } }, "sub-auto").start(); }   // 12.12: подписки сами раз в час (Core.updateDue)
        deep = deepUrl(getIntent());
        // «Подключаться при запуске»: разрешение на VPN уже дано — включаем сразу
        if (core.set.optBoolean("auto") && !NcVpn.on && core.srvs.length() > 0 && VpnService.prepare(this) == null) { Core.note("автоподключение"); startVpn(); }
    }
    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        if ("com.niiiiii.connect.INSTALL".equals(i.getAction())) {    // ответ установщика Android
            int st = i.getIntExtra(android.content.pm.PackageInstaller.EXTRA_STATUS, -999);
            if (st == android.content.pm.PackageInstaller.STATUS_PENDING_USER_ACTION) { Intent c = i.getParcelableExtra(Intent.EXTRA_INTENT); if (c != null) startActivity(c.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); }
            else if (st != android.content.pm.PackageInstaller.STATUS_SUCCESS) { try { upd.put("busy", false).put("err", "Android не установил обновление" + (st == android.content.pm.PackageInstaller.STATUS_FAILURE_ABORTED ? " (отменено)" : "")); } catch (Exception ignored) { } Core.note("обновление: статус " + st); web.evaluateJavascript("api('state').then(draw)", null); }
            return;
        }
        String d = deepUrl(i);
        if (d != null) { deep = d; web.evaluateJavascript("api('state').then(draw)", null); }
    }
    /** 11.12: кнопка «Подключить» в кабинете — niiiiii://add/<ссылка подписки>; сами не добавляем, человек жмёт «Добавить» */
    static String deepUrl(Intent i) {
        if (i == null || i.getData() == null || !"niiiiii".equalsIgnoreCase(i.getData().getScheme())) return null;
        String u = i.getDataString().replaceFirst("(?i)^niiiiii:(//)?(add/)?", "").trim();
        if (u.matches("(?i)^https?%3A.*")) try { u = java.net.URLDecoder.decode(u, "UTF-8"); } catch (Exception ignored) { }
        return u.matches("(?i)^https?://\\S+$") && u.length() < 2000 ? u : null;
    }

    final class Bridge {
        @JavascriptInterface public void call(final String id, final String path, final String args) {
            pool.submit(() -> {
                String out;
                try { out = handle(id, path, new JSONObject(args == null || args.isEmpty() ? "{}" : args)); }
                catch (Exception e) { out = withState("ошибка: " + e.getMessage()); }
                if (out != null) done(id, out);
            });
        }
    }

    void done(String id, String json) {
        ui.post(() -> web.evaluateJavascript("NC_done(" + JSONObject.quote(id) + "," + json + ")", null));
    }

    String handle(String id, String p, JSONObject a) throws Exception {
        String err = null; JSONObject extra = null;
        switch (p) {
            case "state": break;
            case "add": err = core.add(a.optString("text")); core.pingAll(); break;
            case "update": if (a.optString("id").isEmpty()) err = core.updateAll(); else { JSONObject sb = core.sub(a.optString("id")); if (sb != null) err = core.update(sb); } core.pingAll(); break;   // 12.12: и одна подписка
            case "rmsrv": core.removeSrv(a.optString("key")); break;
            case "remove": core.remove(a.optString("id")); break;
            case "ping": core.pingAll(); break;
            case "delay": core.delayAll(); break;          // 13.12: реальная задержка
            case "stats": {
                CoreController cc = NcVpn.core; if (!NcVpn.on || cc == null) return "{}";
                long up = 0, dn = 0; Set<String> sk = core.skip;
                for (String x : String.valueOf(cc.queryAllOutboundTrafficStats()).split(";")) {
                    String[] f = x.split(","); if (f.length != 3 || sk.contains(f[0])) continue;
                    long v; try { v = Long.parseLong(f[2].trim()); } catch (Exception e) { continue; }
                    if (f[1].contains("up")) up += v; else dn += v;
                }
                long t = System.currentTimeMillis(); double dt = lastStat > 0 ? Math.max(0.2, (t - lastStat) / 1000.0) : 1.0; lastStat = t;
                if (statSince != NcVpn.since) { statSince = NcVpn.since; sessTotal = 0; }
                sessTotal += up + dn;
                return new JSONObject().put("down", dn / dt).put("up", up / dt).put("total", sessTotal).toString();
            }
            case "log": return new JSONObject().put("log", Core.log()).toString();
            case "clip": {
                final String[] c = {""}; final java.util.concurrent.CountDownLatch l = new java.util.concurrent.CountDownLatch(1);
                ui.post(() -> { try { android.content.ClipboardManager cm = (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE); android.content.ClipData d = cm.getPrimaryClip();
                    if (d != null && d.getItemCount() > 0) c[0] = String.valueOf(d.getItemAt(0).coerceToText(this)); } catch (Exception ignored) { } l.countDown(); });
                l.await(3, java.util.concurrent.TimeUnit.SECONDS);
                return new JSONObject().put("clip", c[0]).toString();
            }
            case "apps": {
                JSONArray kn = new JSONArray(); for (String[] k : Core.KNOWN) kn.put(k[0]);
                return new JSONObject().put("apps", apps()).put("known", kn).toString();
            }
            case "upd": updCheck(true); err = updErr; break;
            case "updget": err = updInstall(); break;
            case "select":
                core.set.put("line", a.optString("key")); core.save();
                if (NcVpn.on) { startService(new Intent(this, NcVpn.class).setAction(NcVpn.START)); err = waitOn(); }
                break;
            case "connect":
                Intent prep = VpnService.prepare(this);
                if (prep != null) { pendingId = id; ui.post(() -> startActivityForResult(prep, 7)); return null; }   // ответ — после разрешения
                startVpn(); err = waitOn(); pool.submit(() -> subAuto(true)); break;     // 12.12: и подписку свежей, вдруг ключ сменился
            case "disconnect": startService(new Intent(this, NcVpn.class).setAction(NcVpn.STOP)); for (int i = 0; i < 30 && NcVpn.on; i++) Thread.sleep(100); break;
            case "set": {
                String md = a.optString("mode"); if (md.equals("sub") || md.equals("split") || md.equals("global")) core.set.put("mode", md);
                for (String k : new String[]{"hwid", "auto", "autoupd"}) if (a.has(k)) core.set.put(k, a.optBoolean(k));
                JSONArray pf = a.optJSONArray("poff");
                if (pf != null) { JSONArray r = new JSONArray(); for (int i = 0; i < pf.length() && i < 200; i++) { String v = pf.optString(i); if (Core.known(v)) r.put(v); } core.set.put("poff", r); }
                JSONObject ru = a.optJSONObject("rules");
                if (ru != null) { JSONObject r = new JSONObject(); for (String k : new String[]{"proxy", "direct", "block"}) { String v = ru.optString(k); r.put(k, v.length() > 100000 ? v.substring(0, 100000) : v); } core.set.put("rules", r); }
                JSONArray ap = a.optJSONArray("apps");
                if (ap != null) { JSONArray r = new JSONArray(); for (int i = 0; i < ap.length() && i < 500; i++) { String v = ap.optString(i); if (v.matches("[A-Za-z0-9_.]{1,200}")) r.put(v); } core.set.put("apps", r); NcVpn.rebuild = true; }
                core.save();
                if (NcVpn.on && (a.has("mode") || ru != null || ap != null || pf != null)) { startService(new Intent(this, NcVpn.class).setAction(NcVpn.START)); err = waitOn(); }
                break;
            }
            case "check":
                try { extra = core.check(NcVpn.on); } catch (Exception e) { err = "проверка не прошла: " + e.getMessage(); }
                break;
            case "quit": startService(new Intent(this, NcVpn.class).setAction(NcVpn.STOP)); ui.post(this::finishAndRemoveTask); break;
        }
        JSONObject o = new JSONObject(withState(err)); if (extra != null) o.put("check", extra);
        return o.toString();
    }

    void startVpn() {
        Intent i = new Intent(this, NcVpn.class).setAction(NcVpn.START);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i); else startService(i);
    }
    String waitOn() throws InterruptedException {
        NcVpn.err = ""; long t0 = System.currentTimeMillis();
        Thread.sleep(300);
        while (System.currentTimeMillis() - t0 < 15000) { if (!NcVpn.err.isEmpty()) return NcVpn.err; if (NcVpn.on && System.currentTimeMillis() - t0 > 600) return null; Thread.sleep(150); }
        return NcVpn.on ? null : "не удалось подключиться";
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        if (req != 7 || pendingId == null) return;
        final String id = pendingId; pendingId = null;
        if (res == RESULT_OK) pool.submit(() -> { String e; try { startVpn(); e = waitOn(); } catch (Exception x) { e = x.getMessage(); } done(id, withState(e)); });
        else pool.submit(() -> done(id, withState("без разрешения на VPN подключиться нельзя")));
    }

    String withState(String err) {
        try {
            JSONObject o = new JSONObject().put("deep", deep == null ? JSONObject.NULL : deep).put("ver", Core.VER).put("os", "Android").put("on", NcVpn.on).put("since", NcVpn.since / 1000.0)
                    .put("line", core.set.optString("line")).put("core", true).put("err", err == null ? JSONObject.NULL : err);
            deep = null;
            o.put("set", new JSONObject().put("mode", core.set.optString("mode", "sub")).put("tun", true).put("hwid", core.set.optBoolean("hwid", true)).put("socks", Core.SOCKS).put("http", 0)
                    .put("auto", core.set.optBoolean("auto")).put("rules", core.set.optJSONObject("rules")).put("apps", core.set.optJSONArray("apps")).put("poff", core.set.optJSONArray("poff")).put("autoupd", core.set.optBoolean("autoupd", true)));
            o.put("upd", upd);
            JSONArray subs = new JSONArray();
            for (int i = 0; i < core.subs.length(); i++) {
                JSONObject s = core.subs.getJSONObject(i), x = new JSONObject();
                for (String k : new String[]{"id", "name", "count", "updated", "error", "upload", "download", "total", "expire", "web", "support"}) x.put(k, s.opt(k));
                x.put("ours", Core.ours(s.optString("url")));
                subs.put(x);
            }
            JSONArray srv = new JSONArray();
            for (int i = 0; i < core.srvs.length(); i++) {
                JSONObject s = core.srvs.getJSONObject(i); String k = Core.key(s); Integer pg = core.pings.get(k);
                srv.put(new JSONObject().put("key", k).put("name", s.optString("name")).put("kind", s.optString("kind")).put("sub", s.optString("sub")).put("ping", pg == null ? JSONObject.NULL : pg).put("real", core.realAt.containsKey(k)));
            }
            return o.put("subs", subs).put("srvs", srv).toString();
        } catch (Exception e) { return "{\"err\":\"" + e.getMessage() + "\"}"; }
    }

    long lastStat, statSince, sessTotal;
    /** программы с ярлыком на экране (для «Программы напрямую»): название, пакет, значок 64 px */
    JSONArray apps() throws Exception {
        if (appsCache != null) return appsCache;
        android.content.pm.PackageManager pm = getPackageManager(); JSONArray r = new JSONArray(); Set<String> seen = new java.util.HashSet<>();
        for (android.content.pm.ResolveInfo ri : pm.queryIntentActivities(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)) {
            String pk = ri.activityInfo.packageName; if (pk.equals(getPackageName()) || !seen.add(pk)) continue;
            String ic = "";
            try {
                android.graphics.drawable.Drawable d = ri.loadIcon(pm); android.graphics.Bitmap b = android.graphics.Bitmap.createBitmap(64, 64, android.graphics.Bitmap.Config.ARGB_8888);
                d.setBounds(0, 0, 64, 64); d.draw(new android.graphics.Canvas(b)); java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
                b.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, o); ic = android.util.Base64.encodeToString(o.toByteArray(), android.util.Base64.NO_WRAP);
            } catch (Exception ignored) { }
            r.put(new JSONObject().put("pkg", pk).put("name", String.valueOf(ri.loadLabel(pm))).put("icon", ic));
        }
        return appsCache = r;
    }

    static byte[] httpGet(String u, int max) throws Exception {
        java.net.HttpURLConnection q = (java.net.HttpURLConnection) new java.net.URL(u).openConnection(java.net.Proxy.NO_PROXY);
        q.setConnectTimeout(15000); q.setReadTimeout(60000); q.setRequestProperty("User-Agent", "NiiiiiiConnect");
        if (q.getResponseCode() != 200) throw new Exception("GitHub ответил " + q.getResponseCode());
        try (java.io.InputStream in = q.getInputStream()) {
            java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream(); byte[] b = new byte[65536]; int n;
            while ((n = in.read(b)) > 0) { o.write(b, 0, n); if (o.size() > max) throw new Exception("файл слишком большой"); }
            return o.toByteArray();
        }
    }
    static int[] vnum(String v) { String[] p = v.replaceAll("[^0-9.]", "").split("\\."); int[] r = new int[3]; for (int i = 0; i < 3 && i < p.length; i++) try { r[i] = Integer.parseInt(p[i]); } catch (Exception ignored) { } return r; }
    static boolean newer(String a, String b) { int[] x = vnum(a), y = vnum(b); for (int i = 0; i < 3; i++) if (x[i] != y[i]) return x[i] > y[i]; return false; }
    java.io.File updFile(String v) { return new java.io.File(getCacheDir(), "NiiiiiiConnect-" + v + ".apk"); }
    /** 12.12: последняя версия. Сначала страница выпуска (переадресация на …/tag/vX): у неё нет предела API GitHub
     *  в 60 запросов в час с адреса — у мобильных операторов один адрес на многих, и проверка молча не проходила. API — запасной путь */
    static String latest() throws Exception {
        try {
            java.net.HttpURLConnection q = (java.net.HttpURLConnection) new java.net.URL("https://github.com/" + REPO + "/releases/latest").openConnection(java.net.Proxy.NO_PROXY);
            q.setInstanceFollowRedirects(false); q.setRequestMethod("HEAD"); q.setConnectTimeout(15000); q.setReadTimeout(20000); q.setRequestProperty("User-Agent", "NiiiiiiConnect");
            q.getResponseCode(); java.util.regex.Matcher m = java.util.regex.Pattern.compile("/tag/v?(\\d+\\.\\d+\\.\\d+)").matcher(String.valueOf(q.getHeaderField("Location"))); q.disconnect();
            if (m.find()) return m.group(1);
        } catch (Exception ignored) { }
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"tag_name\"\\s*:\\s*\"v?(\\d+\\.\\d+\\.\\d+)\"").matcher(new String(httpGet("https://api.github.com/repos/" + REPO + "/releases/latest", 1 << 20), "UTF-8"));
        if (!m.find()) throw new Exception("GitHub не назвал версию");
        return m.group(1);
    }
    /** раз в час (при запуске и при каждом возвращении в программу; 12.12: раньше только при запуске — пока подключение держит
     *  программу в памяти, проверка не повторялась): есть ли новый выпуск; на Wi‑Fi сразу скачать и проверить APK.
     *  force — кнопка «Проверить»: и при выключенном автообновлении, ошибка в updErr */
    void updCheck(boolean force) {
        try {
            if (!force && (!core.set.optBoolean("autoupd", true) || System.currentTimeMillis() - updChecked < 3600_000L)) return;
            updChecked = System.currentTimeMillis(); updErr = null;
            String v = latest();
            if (!newer(v, Core.VER)) { upd = new JSONObject(); return; } upd = new JSONObject().put("ver", v).put("ready", updFile(v).exists());
            android.net.ConnectivityManager cm = (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (!updFile(v).exists() && cm != null && !cm.isActiveNetworkMetered()) { updDownload(v); upd = new JSONObject().put("ver", v).put("ready", true); }
            Core.note("есть версия " + v);
            ui.post(() -> web.evaluateJavascript("api('state').then(draw)", null));
        } catch (Exception e) { updErr = String.valueOf(e.getMessage()); Core.note("проверка обновлений: " + e.getMessage()); }
    }
    @Override protected void onResume() {
        super.onResume(); if (core != null) pool.submit(() -> { updCheck(false); subAuto(false); });
        // 12.12: страница не отвечает после сна — загрузить заново (иначе пустое окно до перезапуска)
        if (web != null) { final boolean[] ok = {false}; web.evaluateJavascript("typeof draw", r -> ok[0] = true);
            ui.postDelayed(() -> { if (!ok[0] && web != null) { core.note("страница не ответила после сна — перезагружаю"); web.reload(); } }, 2500); }
    }

    /** 12.12: обновить подписки, срок которых вышел (fresh — при подключении, старше 10 минут); сменился ключ выбранного сервера — переподключить */
    void subAuto(boolean fresh) {
        int r = core.updateDue(fresh); if (r == 0) return;
        if (r == 2 && NcVpn.on) { core.note("сервер в подписке изменился — переподключаю"); startService(new Intent(this, NcVpn.class).setAction(NcVpn.START)); }
        core.pingAll(); ui.post(() -> { if (web != null) web.evaluateJavascript("api('state').then(draw)", null); });
    }
    void updDownload(String v) throws Exception {
        String name = "NiiiiiiConnect-" + v + ".apk", base = "https://github.com/" + REPO + "/releases/download/v" + v + "/";
        java.util.regex.Matcher w = java.util.regex.Pattern.compile("([0-9a-f]{64})\\s+\\*?" + java.util.regex.Pattern.quote(name)).matcher(new String(httpGet(base + "SHA256SUMS.txt", 1 << 16), "UTF-8"));
        if (!w.find()) throw new Exception("в выпуске нет контрольной суммы");
        byte[] apk = httpGet(base + name, 200 << 20);
        StringBuilder h = new StringBuilder(); for (byte x : java.security.MessageDigest.getInstance("SHA-256").digest(apk)) h.append(String.format("%02x", x));
        if (!h.toString().equals(w.group(1))) throw new Exception("контрольная сумма не совпала");
        for (java.io.File f : getCacheDir().listFiles()) if (f.getName().endsWith(".apk")) f.delete();
        java.io.File t = new java.io.File(getCacheDir(), name + ".part"); try (java.io.FileOutputStream o = new java.io.FileOutputStream(t)) { o.write(apk); }
        if (!t.renameTo(updFile(v))) throw new Exception("не удалось сохранить файл");
    }
    /** кнопка «Обновить»: скачать (если ещё нет) и передать установщику Android — он спросит подтверждение */
    String updInstall() {
        String v = upd.optString("ver"); if (v.isEmpty()) return "новой версии нет";
        try {
            if (Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
                ui.post(() -> startActivity(new Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + getPackageName()))));
                return "Разрешите установку обновлений для Niiiiii Connect и нажмите «Обновить» ещё раз";
            }
            upd.put("busy", true).put("err", JSONObject.NULL);
            if (!updFile(v).exists()) updDownload(v);
            android.content.pm.PackageInstaller pi = getPackageManager().getPackageInstaller();
            android.content.pm.PackageInstaller.SessionParams sp = new android.content.pm.PackageInstaller.SessionParams(android.content.pm.PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            sp.setAppPackageName(getPackageName());
            int sid = pi.createSession(sp);
            try (android.content.pm.PackageInstaller.Session se = pi.openSession(sid)) {
                try (java.io.OutputStream o = se.openWrite("app.apk", 0, updFile(v).length()); java.io.FileInputStream in = new java.io.FileInputStream(updFile(v))) {
                    byte[] b = new byte[65536]; int n; while ((n = in.read(b)) > 0) o.write(b, 0, n); se.fsync(o);
                }
                android.app.PendingIntent p = android.app.PendingIntent.getActivity(this, 3, new Intent(this, MainActivity.class).setAction("com.niiiiii.connect.INSTALL").addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                        android.app.PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? android.app.PendingIntent.FLAG_MUTABLE : 0));
                se.commit(p.getIntentSender());
            }
            upd.put("ready", true); Core.note("обновление " + v + " передано установщику");
            return null;
        } catch (Exception e) { try { upd.put("busy", false); } catch (Exception ignored) { } Core.note("обновление: " + e.getMessage()); return "обновление не скачалось: " + e.getMessage(); }
    }

    @Override public void onBackPressed() {
        web.evaluateJavascript("window.NC_back&&NC_back()", v -> { if (!"true".equals(v)) moveTaskToBack(true); });
    }
}
