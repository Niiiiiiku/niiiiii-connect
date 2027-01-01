package com.niiiiii.connect;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.provider.Settings;

import org.json.JSONObject;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;
import java.util.Locale;

/** 1.4.0 (T-81): сторож подключения. Помнит, что программа работала, и замечает, если её закрыл телефон; после смены сети и остановки ядра
 *  переподключает; при включённом экране проверяет связь и одной строкой говорит, что не так. С выключенным экраном телефон не будит */
final class Keep {
    static final long LOOK = 120_000L, SLOW = 300_000L, BEAT = 170_000L, GAP = 600_000L, AGAIN = 600_000L, DAYS3 = 3 * 86400_000L;
    private static final Object L = new Object();
    private static NcVpn svc; private static BroadcastReceiver scr; private static ConnectivityManager.NetworkCallback cb;
    private static Network net; private static volatile boolean noNet; private static boolean moved, awake;       // moved — сеть сменилась; awake — экран включили
    private static boolean born; static volatile boolean back;      // back — подключение оборвал телефон, а не человек: при открытии программы включить снова
    /** что не так: {k: nonet | inet | fix | server | end, x: текст}; null — всё хорошо */
    static volatile JSONObject diag;

    static SharedPreferences mem(Context c) { return c.getSharedPreferences("keep", Context.MODE_PRIVATE); }

    // ---------- телефон закрыл программу ----------
    /** раз на процесс: прошлый раз программа работала и не попрощалась — её закрыли. Перезагрузка телефона и обновление программы не в счёт */
    static void born(Context c) { born(c, false); }
    /** quick — Android поднял программу сразу сам: перерыва почти не было, карточка не нужна */
    static synchronized void born(Context c, boolean quick) {
        if (born) return; born = true;
        try {
            SharedPreferences m = mem(c); long at = m.getLong("beat", 0), now = System.currentTimeMillis();
            if (!m.getBoolean("live", false) || at == 0) return;
            m.edit().putBoolean("live", false).commit();
            if (at < now - SystemClock.elapsedRealtime() || at < c.getPackageManager().getPackageInfo(c.getPackageName(), 0).lastUpdateTime) return;
            back = true; String why = "";
            if (Build.VERSION.SDK_INT >= 30) {
                List<ApplicationExitInfo> x = c.getSystemService(ActivityManager.class).getHistoricalProcessExitReasons(null, 0, 1);
                if (!x.isEmpty() && x.get(0).getTimestamp() >= at - 60_000L) {
                    int r = x.get(0).getReason(); at = Math.max(at, x.get(0).getTimestamp()); why = ", причина Android " + r;
                    if (r == ApplicationExitInfo.REASON_CRASH || r == ApplicationExitInfo.REASON_CRASH_NATIVE || r == ApplicationExitInfo.REASON_ANR) { Core.note("прошлый раз программа упала сама" + why, "e"); return; }
                }
            }
            long gap = now - at; Core.note("телефон закрыл приложение, не работало до " + Math.max(1, gap / 60_000L) + " мин" + why, "w");
            if (gap >= GAP && !quick) m.edit().putLong("kill", at).apply();
        } catch (Exception e) { Core.note("прошлый запуск: " + e, "w"); }
    }
    static void live(Context c, boolean v) { mem(c).edit().putBoolean("live", v).putLong("beat", System.currentTimeMillis()).commit(); }

    static boolean free(Context c) { return c.getSystemService(PowerManager.class).isIgnoringBatteryOptimizations(c.getPackageName()); }
    /** страницы автозапуска у оболочек, где без него программу закрывают */
    static final String[][] AUTO = {
        {"xiaomi redmi poco", "com.miui.securitycenter/com.miui.permcenter.autostart.AutoStartManagementActivity"},
        {"huawei honor", "com.huawei.systemmanager/com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity"},
        {"oppo realme oneplus", "com.coloros.safecenter/com.coloros.safecenter.startupapp.StartupAppListActivity"},
        {"vivo iqoo", "com.vivo.permissionmanager/com.vivo.permissionmanager.activity.BgStartUpManagerActivity"},
    };
    static String auto() { String b = (Build.MANUFACTURER + " " + Build.BRAND).toLowerCase(Locale.ROOT); for (String[] a : AUTO) for (String n : a[0].split(" ")) if (b.contains(n)) return a[1]; return null; }
    static JSONObject bg(Context c) throws Exception {
        SharedPreferences m = mem(c); long k = m.getLong("kill", 0); boolean show = k > m.getLong("hide", 0) && System.currentTimeMillis() - k < DAYS3;
        return new JSONObject().put("free", free(c)).put("auto", auto() != null).put("kill", show ? k : 0);
    }
    static void hide(Context c) { mem(c).edit().putLong("hide", System.currentTimeMillis()).apply(); }
    /** открыть нужную страницу настроек телефона; где её нет — страницу самой программы */
    static void open(Context c, String what) {
        Uri me = Uri.parse("package:" + c.getPackageName()); Intent page = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, me), i = page;
        if (what.equals("auto") && auto() != null) i = new Intent().setComponent(ComponentName.unflattenFromString(auto()));
        else if (what.equals("bat") && !free(c)) i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, me);
        try { c.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); }
        catch (Exception e) { try { c.startActivity(page.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); } catch (Exception x) { Core.note("настройки телефона: " + x, "w"); } }
    }

    // ---------- сторож ----------
    static void start(NcVpn s) {
        born(s);
        synchronized (L) {
            if (svc != null) stop();
            svc = s; net = null; noNet = moved = awake = false;
            scr = new BroadcastReceiver() { @Override public void onReceive(Context x, Intent i) { synchronized (L) { awake = true; L.notifyAll(); } } };
            s.registerReceiver(scr, new IntentFilter(Intent.ACTION_SCREEN_ON));
            cb = new ConnectivityManager.NetworkCallback() {     
                @Override public void onAvailable(Network n) { synchronized (L) { if (noNet || net != null && !net.equals(n)) moved = true; net = n; noNet = false; if (moved) L.notifyAll(); } }
                @Override public void onLost(Network n) { synchronized (L) { if (n.equals(net)) { noNet = true; L.notifyAll(); } } }
            };
            // обычная «сеть по умолчанию» после включения показывает само подключение; нужна сеть телефона под ним
            NetworkRequest q = new NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build();
            ConnectivityManager cm = s.getSystemService(ConnectivityManager.class); Handler h = new Handler(Looper.getMainLooper());
            try { if (Build.VERSION.SDK_INT >= 31) cm.registerBestMatchingNetworkCallback(q, cb, h); else cm.requestNetwork(q, cb); } catch (Exception e) { cb = null; Core.note("смена сети: " + e, "w"); }
        }
        Thread t = new Thread(() -> loop(s), "keep"); t.setDaemon(true); t.start();
    }
    static void stop() {
        synchronized (L) {
            if (svc == null) return;
            try { svc.unregisterReceiver(scr); } catch (Exception ignored) { }
            if (cb != null) try { svc.getSystemService(ConnectivityManager.class).unregisterNetworkCallback(cb); } catch (Exception ignored) { }
            svc = null; cb = null; diag = null; L.notifyAll();
        }
    }
    private static boolean mine(NcVpn s) { synchronized (L) { return svc == s; } }
    private static void nap(long ms) throws InterruptedException { Thread.sleep(ms); }

    private static void loop(NcVpn s) {
        PowerManager pm = s.getSystemService(PowerManager.class); long looked = 0, beat = 0, sub = SystemClock.elapsedRealtime(); int bad = 0; long[] fixed = {-AGAIN};
        try {
            while (true) {
                boolean mv, off;
                synchronized (L) {
                    if (svc != s) return;
                    if (!moved && !awake) L.wait(bad > 0 ? new long[]{2000, 5000, 15000, 60000}[Math.min(bad, 4) - 1] : !pm.isInteractive() ? SLOW : diag != null ? 20_000L : 60_000L);
                    if (svc != s) return;
                    mv = moved; off = noNet; moved = awake = false;
                }
                long now = SystemClock.elapsedRealtime();
                if (!NcVpn.on || NcVpn.busy) { if (!NcVpn.on) { bad = 0; say(s, null, null); } continue; }
                if (now - beat > BEAT) { beat = now; live(s, true); }
                try {
                    if (!MainActivity.subLoop && now - sub > AGAIN) { sub = now; MainActivity.subAuto(s, false); }      // службу подняли без окна — подписку обновляем отсюда
                    if (mv) { nap(2000); if (!mine(s)) return; Core.note("сеть телефона сменилась — переподключаю"); s.renew(); looked = 0; }
                    else if (off) { nap(4000); if (!mine(s)) return; if (noNet) say(s, "nonet", "На телефоне нет интернета"); continue; }
                    if (NcVpn.on && !s.running()) { bad++; Core.note("ядро остановилось — запускаю снова", "w"); if (s.renew()) bad = 0; looked = 0; if (bad > 0) { say(s, "fix", "Переподключаюсь…"); continue; } }
                    boolean lit = pm.isInteractive();      // экран выключен: один запрос раз в 5 минут и только если телефон сам не спит
                    if (NcVpn.on && !pm.isDeviceIdleMode() && SystemClock.elapsedRealtime() - looked > (!lit ? SLOW : diag != null ? 20_000L : LOOK) - 5000) { look(s, fixed, lit); looked = SystemClock.elapsedRealtime(); }
                } catch (InterruptedException e) { throw e; } catch (Exception e) { Core.note("проверка связи: " + e, "w"); }
            }
        } catch (InterruptedException ignored) { }
    }

    /** по порядку: сервер, интернет телефона, переподключение, подписка. Другой сервер сами не выбираем: страну выбрал человек */
    private static void look(NcVpn s, long[] fixed, boolean lit) throws Exception {
        Core c = Core.get(s);
        if (c.alive()) { ok(s); return; }
        nap(3000); if (!same(s)) return;
        if (c.alive()) { ok(s); return; }
        if (!direct()) { if (same(s) && lit) say(s, noNet ? "nonet" : "inet", noNet ? "На телефоне нет интернета" : "Интернет телефона не отвечает"); return; }
        if (SystemClock.elapsedRealtime() - fixed[0] > AGAIN) {
            fixed[0] = SystemClock.elapsedRealtime(); Core.note("сервер не отвечает — переподключаю", "w"); say(s, "fix", "Переподключаюсь…");
            if (!same(s)) return;
            s.renew(); nap(5000); if (!same(s)) return;
            if (c.alive()) { ok(s); return; }
            MainActivity.subAuto(s, true); nap(5000); if (!same(s)) return;
            if (c.alive()) { ok(s); return; }
        }
        if (!lit) return;      // сказать, когда на экран посмотрят
        JSONObject sv = c.server(c.set.optString("line")), sb = sv == null ? null : c.sub(sv.optString("sub")); long end = sb == null ? 0 : sb.optLong("expire");
        if (end > 0 && end * 1000 < System.currentTimeMillis()) say(s, "end", "Срок подписки закончился"); else say(s, "server", "Сервер не отвечает. Попробуйте другой");
    }
    private static boolean same(NcVpn s) { return mine(s) && NcVpn.on; }
    private static void ok(NcVpn s) { if (diag != null && !"nonet".equals(diag.optString("k"))) Core.note("связь восстановлена"); say(s, null, null); }
    /** интернет самого телефона, мимо сервера */
    private static boolean direct() {
        for (String h : new String[]{"ya.ru", "vk.com", "www.google.com"}) try (Socket q = new Socket()) { q.connect(new InetSocketAddress(h, 443), 3000); return true; } catch (Exception ignored) { }
        return false;
    }
    private static void say(NcVpn s, String k, String x) {
        String was = diag == null ? null : diag.optString("k"); if (k == null ? was == null : k.equals(was)) return;
        try { diag = k == null ? null : new JSONObject().put("k", k).put("x", x); } catch (Exception ignored) { }
        if (k != null && !k.equals("fix")) Core.note(x, "w");
        s.renote(); show(s); MainActivity.refresh();
    }

    // ---------- плитка, виджет, уведомление ----------
    static void show(Context c) { try { Tile.paint(); Widget.draw(c); } catch (Exception e) { Core.note("виджет: " + e, "w"); } }
    static boolean otherVpn(Context c) {
        try { ConnectivityManager cm = c.getSystemService(ConnectivityManager.class); for (Network n : cm.getAllNetworks()) { NetworkCapabilities a = cm.getNetworkCapabilities(n); if (a != null && a.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return true; } } catch (Exception ignored) { }
        return false;
    }
    static void lost(Context c, String x) {
        NotificationManager nm = c.getSystemService(NotificationManager.class); nm.createNotificationChannel(new NotificationChannel("alert", "Подключение прервано", NotificationManager.IMPORTANCE_DEFAULT));
        PendingIntent on = PendingIntent.getActivity(c, 4, new Intent(c, Flip.class).putExtra(Flip.ON, true).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE);
        nm.notify(3, new Notification.Builder(c, "alert").setSmallIcon(R.drawable.ic_stat).setContentTitle("Подключение отключено").setContentText(x).setAutoCancel(true)
                .setContentIntent(PendingIntent.getActivity(c, 0, new Intent(c, MainActivity.class), PendingIntent.FLAG_IMMUTABLE)).addAction(new Notification.Action.Builder(null, "Включить", on).build()).build());
    }
}
