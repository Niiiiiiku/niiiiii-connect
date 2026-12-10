package com.niiiiii.connect;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;

import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;

/** VPN Android: интерфейс и маршруты, дескриптор отдаётся ядру Xray (вход tun); само приложение идёт мимо VPN */
public class NcVpn extends VpnService {
    public static final String START = "start", STOP = "stop";
    public static volatile boolean on; public static volatile long since; public static volatile String err = "";
    static CoreController core; static ParcelFileDescriptor tun;

    @Override public int onStartCommand(Intent i, int flags, int id) {
        if (i != null && STOP.equals(i.getAction())) { stop(); stopSelf(); return START_NOT_STICKY; }
        foreground();
        new Thread(this::start).start();
        return START_STICKY;
    }

    void foreground() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= 26) nm.createNotificationChannel(new NotificationChannel("vpn", "Подключение", NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent off = PendingIntent.getService(this, 1, new Intent(this, NcVpn.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, "vpn").setSmallIcon(R.drawable.ic_stat).setContentTitle("Niiiiii Connect").setContentText("Подключено")
                .setContentIntent(open).setOngoing(true).addAction(new Notification.Action.Builder(null, "Отключить", off).build()).build();
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE); else startForeground(1, n);
    }

    synchronized void start() {
        Core c = Core.get(this);
        try {
            stopCore();
            JSONObject sv = c.server(c.set.optString("line"));
            if (sv == null) throw new Exception("нет серверов: добавьте подписку");
            assets();
            Libv2ray.initCoreEnv(getFilesDir().getAbsolutePath(), "");
            String cfg = c.build(sv).toString();
            if (tun == null) {
                Builder b = new Builder().setSession("Niiiiii Connect").setMtu(1500)
                        .addAddress("172.19.0.1", 30).addRoute("0.0.0.0", 0).addDnsServer("1.1.1.1");
                try { b.addAddress("fdfe:dcba:9876::1", 126).addRoute("::", 0); } catch (Exception ignored) { }
                b.addDisallowedApplication(getPackageName());
                if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);
                tun = b.establish();
                if (tun == null) throw new Exception("Android не дал включить VPN");
            }
            core = Libv2ray.newCoreController(new CoreCallbackHandler() {
                public long onEmitStatus(long p0, String p1) { return 0; }
                public long shutdown() { return 0; }
                public long startup() { return 0; }
            });
            core.startLoop(cfg, tun.getFd());
            on = true; since = System.currentTimeMillis(); err = "";
        } catch (Exception e) {
            err = String.valueOf(e.getMessage()); on = false; stop(); stopSelf();
        }
    }

    /** базы geoip/geosite — из пакета в папку приложения (ядро ищет их там) */
    void assets() {
        for (String f : new String[]{"geoip.dat", "geosite.dat"}) {
            File t = new File(getFilesDir(), f);
            if (t.exists() && t.lastModified() > getPackageManagerTime()) continue;
            try (InputStream in = getAssets().open(f); FileOutputStream o = new FileOutputStream(t)) { o.write(Core.readAll(in)); } catch (Exception ignored) { }
        }
    }
    long getPackageManagerTime() { try { return getPackageManager().getPackageInfo(getPackageName(), 0).lastUpdateTime; } catch (Exception e) { return 0; } }

    static synchronized void stopCore() {
        if (core != null) { try { core.stopLoop(); } catch (Exception ignored) { } core = null; }
    }
    void stop() {
        stopCore();
        if (tun != null) { try { tun.close(); } catch (Exception ignored) { } tun = null; }
        on = false; stopForeground(STOP_FOREGROUND_REMOVE);
    }

    @Override public void onRevoke() { stop(); stopSelf(); }
    @Override public void onDestroy() { stop(); super.onDestroy(); }
}
