package com.niiiiii.connect;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.VpnService;
import android.os.PowerManager;

import org.json.JSONObject;

import java.net.HttpURLConnection;
import java.net.URL;

/** 1.3.3: кнопка кабинета без браузера. Пока работает служба и включён экран, приложение держит один запрос к своему кабинету (…/account?w=…),
 *  и тот отвечает «on» или «off», когда человек нажал кнопку. Адреса подписки в запросе нет, только его отпечаток и подпись им.
 *  Слушают лишь те, кто уже пользовался кнопкой или поставил файл из кабинета, и пока кабинет на запросы отвечает */
final class Listen {
    private static final Object L = new Object();
    private static NcVpn svc; private static BroadcastReceiver scr; private static HttpURLConnection q; private static long quiet;      // quiet — до какого времени не спрашивать

    static boolean used(Core c) { return c.set.optBoolean("hwid", true) && (!c.set.optString("tap").isEmpty() || !c.set.optString("inkey").isEmpty()); }
    /** оставлять ли службу работать на паузе */
    static boolean wanted(Core c) { return c.set.optBoolean("listen") && used(c); }

    static void start(NcVpn s) {
        synchronized (L) {
            if (svc != null) stop();
            svc = s; quiet = 0;
            scr = new BroadcastReceiver() { @Override public void onReceive(Context x, Intent i) { if (Intent.ACTION_SCREEN_OFF.equals(i.getAction())) drop(); synchronized (L) { L.notifyAll(); } } };
            IntentFilter f = new IntentFilter(Intent.ACTION_SCREEN_ON); f.addAction(Intent.ACTION_SCREEN_OFF); s.registerReceiver(scr, f);
        }
        Thread t = new Thread(() -> loop(s), "listen"); t.setDaemon(true); t.start();
    }
    static void stop() {
        synchronized (L) {
            if (svc != null) try { svc.unregisterReceiver(scr); } catch (Exception ignored) { }
            svc = null; drop(); L.notifyAll();
        }
    }
    /** нажали кнопку через браузер: можно слушать сразу */
    static void poke() { synchronized (L) { quiet = 0; L.notifyAll(); } }
    /** оборвать запрос; не в главном потоке: закрытие соединения — тоже сеть */
    private static void drop() { HttpURLConnection x = q; q = null; if (x != null) new Thread(x::disconnect, "drop").start(); }

    private static void loop(NcVpn s) {
        Core c = Core.get(s); PowerManager pm = s.getSystemService(PowerManager.class); int bad = 0;
        try {
            while (true) {
                synchronized (L) {
                    while (svc == s && (!used(c) || !pm.isInteractive() || System.currentTimeMillis() < quiet)) { long w = quiet - System.currentTimeMillis(); L.wait(w > 0 ? w : 0); bad = 0; }
                    if (svc != s) return;
                }
                long t = System.currentTimeMillis(); int code = 0; String r = "";
                try {
                    HttpURLConnection x = open(c); if (x == null) { rest(1800); continue; }
                    q = x; code = x.getResponseCode(); if (code == 200) r = new String(Core.readAll(x.getInputStream()), "UTF-8").trim(); else x.disconnect();      // удачное соединение остаётся для следующего запроса: меньше работы радио
                } catch (Exception ignored) { code = 0; }
                synchronized (L) { if (svc != s) return; }
                if (code == 200) {
                    bad = 0; allow(c, true);
                    if (!r.isEmpty()) try { act(s, c, r); } catch (InterruptedException e) { throw e; } catch (Exception e) { Core.note("кнопка кабинета: " + e, "e"); } else if (System.currentTimeMillis() - t < 3000) nap(3000);
                } else if (code == 0 || code >= 500) { if (pm.isInteractive()) nap(Math.min(60, 2 << Math.min(bad++, 5)) * 1000L); }
                else { allow(c, false); if (!NcVpn.on && !NcVpn.busy) s.leave(); rest(1800); }          // кабинет этого не умеет или кнопка этому человеку не положена
            }
        } catch (InterruptedException ignored) { }
    }
    private static void nap(long ms) throws InterruptedException { synchronized (L) { L.wait(ms); } }
    private static void rest(int sec) { synchronized (L) { quiet = System.currentTimeMillis() + sec * 1000L; } }
    private static void allow(Core c, boolean v) { try { if (c.set.optBoolean("listen") != v) { c.set.put("listen", v); c.save(); Core.note(v ? "кнопка кабинета: слушаю" : "кнопка кабинета: только через браузер"); } } catch (Exception ignored) { } }

    /** запрос к кабинету: время и до четырёх подписок одного адреса, каждая — отпечаток и подпись; null — подписок кабинета нет */
    private static HttpURLConnection open(Core c) throws Exception {
        String base = null, t = String.valueOf(System.currentTimeMillis() / 1000), hw = c.hwid(); StringBuilder w = new StringBuilder(t);
        for (int i = 0, n = 0; i < c.subs.length() && n < 4; i++) {
            JSONObject x = c.subs.optJSONObject(i); String u = x == null ? "" : x.optString("url"); if (!Core.ours(u)) continue;
            URL a = new URL(u); String b = a.getProtocol() + "://" + a.getAuthority(); if (base == null) base = b; else if (!base.equals(b)) continue;
            w.append('.').append(Core.sha(u), 0, 16).append(Switch.mac(u, "w|" + t + "|" + hw)); n++;
        }
        if (base == null) return null;
        HttpURLConnection q = (HttpURLConnection) new URL(base + "/account?w=" + w).openConnection(); q.setInstanceFollowRedirects(false); q.setUseCaches(false); q.setConnectTimeout(8000); q.setReadTimeout(40000);
        q.setRequestProperty("User-Agent", "NiiiiiiConnect/" + Core.VER + " (Android)"); q.setRequestProperty("X-Hwid", hw);
        String d = c.set.optString("tap"); q.setRequestProperty("X-Nc-State", (NcVpn.on ? "on" : "off") + (d.isEmpty() ? "" : "." + d));
        return q;
    }

    private static void act(NcVpn s, Core c, String r) throws Exception {
        if (!r.matches("(on|off)\\.[0-9a-f]{8}")) return;
        boolean v = r.startsWith("on"); String d = r.substring(r.length() - 8);
        if (!d.equals(c.set.optString("tap"))) { c.set.put("tap", d); c.save(); }
        if (v == NcVpn.on && !NcVpn.busy) return;          // уже так: следующий запрос сам об этом скажет
        // prepare() отбирает подключение у другой программы, поэтому только здесь, по нажатию, а не в цикле
        if (v && VpnService.prepare(s) != null) { Core.note("кнопка кабинета: нужно разрешение Android, откройте программу", "w"); return; }
        Core.note(v ? "включено кнопкой кабинета, без браузера" : "пауза кнопкой кабинета, без браузера"); s.turn(v);
        for (int i = 0; i < 200 && (NcVpn.busy || NcVpn.on != v) && NcVpn.err.isEmpty(); i++) Thread.sleep(100);
    }
}
