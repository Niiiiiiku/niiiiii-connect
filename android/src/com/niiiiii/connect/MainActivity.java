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
        });
        s.setAllowFileAccessFromFileURLs(false); s.setAllowUniversalAccessFromFileURLs(false); s.setGeolocationEnabled(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW); s.setSaveFormData(false);
        web.setWebChromeClient(null);
        web.addJavascriptInterface(new Bridge(), "NC");
        setContentView(web);
        web.loadUrl("file:///android_asset/ui.html");
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
        pool.submit(core::pingAll);
        deep = deepUrl(getIntent());
        // «Подключаться при запуске»: разрешение на VPN уже дано — включаем сразу
        if (core.set.optBoolean("auto") && !NcVpn.on && core.srvs.length() > 0 && VpnService.prepare(this) == null) { Core.note("автоподключение"); startVpn(); }
    }
    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i); String d = deepUrl(i);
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
            case "update": err = core.updateAll(); core.pingAll(); break;
            case "remove": core.remove(a.optString("id")); break;
            case "ping": core.pingAll(); break;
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
            case "apps": return new JSONObject().put("apps", apps()).toString();
            case "select":
                core.set.put("line", a.optString("key")); core.save();
                if (NcVpn.on) { startService(new Intent(this, NcVpn.class).setAction(NcVpn.START)); err = waitOn(); }
                break;
            case "connect":
                Intent prep = VpnService.prepare(this);
                if (prep != null) { pendingId = id; ui.post(() -> startActivityForResult(prep, 7)); return null; }   // ответ — после разрешения
                startVpn(); err = waitOn(); break;
            case "disconnect": startService(new Intent(this, NcVpn.class).setAction(NcVpn.STOP)); for (int i = 0; i < 30 && NcVpn.on; i++) Thread.sleep(100); break;
            case "set": {
                String md = a.optString("mode"); if (md.equals("sub") || md.equals("split") || md.equals("global")) core.set.put("mode", md);
                for (String k : new String[]{"hwid", "auto"}) if (a.has(k)) core.set.put(k, a.optBoolean(k));
                JSONObject ru = a.optJSONObject("rules");
                if (ru != null) { JSONObject r = new JSONObject(); for (String k : new String[]{"proxy", "direct", "block"}) { String v = ru.optString(k); r.put(k, v.length() > 100000 ? v.substring(0, 100000) : v); } core.set.put("rules", r); }
                JSONArray ap = a.optJSONArray("apps");
                if (ap != null) { JSONArray r = new JSONArray(); for (int i = 0; i < ap.length() && i < 500; i++) { String v = ap.optString(i); if (v.matches("[A-Za-z0-9_.]{1,200}")) r.put(v); } core.set.put("apps", r); NcVpn.rebuild = true; }
                core.save();
                if (NcVpn.on && (a.has("mode") || ru != null || ap != null)) { startService(new Intent(this, NcVpn.class).setAction(NcVpn.START)); err = waitOn(); }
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
                    .put("auto", core.set.optBoolean("auto")).put("rules", core.set.optJSONObject("rules")).put("apps", core.set.optJSONArray("apps")));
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
                srv.put(new JSONObject().put("key", k).put("name", s.optString("name")).put("kind", s.optString("kind")).put("sub", s.optString("sub")).put("ping", pg == null ? JSONObject.NULL : pg));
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

    @Override public void onBackPressed() {
        web.evaluateJavascript("window.NC_back&&NC_back()", v -> { if (!"true".equals(v)) moveTaskToBack(true); });
    }
}
