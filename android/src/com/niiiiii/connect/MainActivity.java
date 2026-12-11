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

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Окно — тот же ui.html, что на Linux и macOS; вместо запросов к серверу страница зовёт мост NC */
public class MainActivity extends Activity {
    WebView web; Core core; final ExecutorService pool = Executors.newCachedThreadPool(); final Handler ui = new Handler(Looper.getMainLooper());
    String pendingId; boolean wantOn;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        core = Core.get(this);
        getWindow().setStatusBarColor(Color.parseColor("#16141c")); getWindow().setNavigationBarColor(Color.parseColor("#16141c"));
        web = new WebView(this); web.setBackgroundColor(Color.parseColor("#16141c"));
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
            case "select":
                core.set.put("line", a.optString("key")); core.save();
                if (NcVpn.on) { startService(new Intent(this, NcVpn.class).setAction(NcVpn.START)); err = waitOn(); }
                break;
            case "connect":
                Intent prep = VpnService.prepare(this);
                if (prep != null) { pendingId = id; ui.post(() -> startActivityForResult(prep, 7)); return null; }   // ответ — после разрешения
                startVpn(); err = waitOn(); break;
            case "disconnect": startService(new Intent(this, NcVpn.class).setAction(NcVpn.STOP)); for (int i = 0; i < 30 && NcVpn.on; i++) Thread.sleep(100); break;
            case "set":
                for (String k : new String[]{"mode", "hwid"}) if (a.has(k)) core.set.put(k, a.get(k));
                core.save();
                if (NcVpn.on && a.has("mode")) { startService(new Intent(this, NcVpn.class).setAction(NcVpn.START)); err = waitOn(); }
                break;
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
            JSONObject o = new JSONObject().put("ver", Core.VER).put("os", "Android").put("on", NcVpn.on).put("since", NcVpn.since / 1000.0)
                    .put("line", core.set.optString("line")).put("core", true).put("err", err == null ? JSONObject.NULL : err);
            o.put("set", new JSONObject().put("mode", core.set.optString("mode", "sub")).put("tun", true).put("hwid", core.set.optBoolean("hwid", true)).put("socks", Core.SOCKS).put("http", 0));
            JSONArray subs = new JSONArray();
            for (int i = 0; i < core.subs.length(); i++) {
                JSONObject s = core.subs.getJSONObject(i), x = new JSONObject();
                for (String k : new String[]{"id", "name", "count", "updated", "error", "upload", "download", "total", "expire", "web", "support"}) x.put(k, s.opt(k));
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

    @Override public void onBackPressed() { moveTaskToBack(true); }
}
