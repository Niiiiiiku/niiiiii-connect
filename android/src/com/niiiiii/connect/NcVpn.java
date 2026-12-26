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

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;

import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;

/** VPN Android: интерфейс и маршруты, дескриптор отдаётся ядру Xray (вход tun); само приложение идёт мимо VPN */
public class NcVpn extends VpnService {
    public static final String START = "start", STOP = "stop", PAUSE = "pause", HOLD = "hold";      // hold — на паузе, но слушать кнопку кабинета (1.3.3)
    public static volatile boolean on; public static volatile long since; public static volatile String err = ""; public static volatile boolean busy;      // busy — запуск ещё идёт
    /** включение и выключение — строго по очереди, одно за другим (21.12: «Отключить» во время запуска оставляло ядро без туннеля) */
    static final java.util.concurrent.ExecutorService WORK = java.util.concurrent.Executors.newSingleThreadExecutor();
    static CoreController core; static ParcelFileDescriptor tun;
    /** список «Программы напрямую» поменялся: подключение Android надо создать заново (список задаётся при создании) */
    public static volatile boolean rebuild;

    private volatile int last;
    @Override public void onCreate() { super.onCreate(); Listen.start(this); }
    @Override public int onStartCommand(Intent i, int flags, int id) {
        String a = i == null ? c().set.optBoolean("paused") ? HOLD : START : String.valueOf(i.getAction()); last = id;      // null — Android сам поднял службу заново: на паузе не включаться
        if (HOLD.equals(a)) {
            boolean live = on || busy;
            try { foreground(!live); if (!live && !Listen.wanted(c())) leave(); } catch (Exception e) { Core.note("пауза без службы: " + e, "w"); if (!live) stopSelf(id); }
            return live ? START_STICKY : START_NOT_STICKY;
        }
        if (PAUSE.equals(a) || STOP.equals(a)) { WORK.execute(() -> pause(PAUSE.equals(a), id)); return START_NOT_STICKY; }
        try { foreground(false); } catch (Exception e) {      // Android 12+ не даёт поднять службу из фона
            err = "Android не дал запустить подключение из фона"; busy = false; Core.note(err + ": " + e, "e"); stopSelf(id); return START_NOT_STICKY; }
        busy = true; WORK.execute(() -> start(id));
        return START_STICKY;
    }

    Core c() { return Core.get(this); }
    /** пауза: туннель снят; служба остаётся с уведомлением «Пауза», если слушает кнопку кабинета, иначе закрывается, как раньше */
    void pause(boolean note, int id) {
        paused(true); boolean hold = note && Listen.wanted(c());
        if (hold) try { foreground(true); } catch (Exception e) { hold = false; Core.note("пауза без службы: " + e, "w"); }
        stop(!hold); c().tell(false); if (note && !hold) pauseNote(); MainActivity.refresh(); if (!hold) stopSelf(id);
    }
    /** нажали кнопку кабинета: служба уже работает, поэтому прямо, без запуска из фона */
    void turn(boolean v) {
        if (v) { err = ""; busy = true; foreground(false); WORK.execute(() -> { start(last); again(); MainActivity.refresh(); }); } else WORK.execute(() -> { pause(true, last); again(); });
    }
    /** чтобы Android знал, поднимать ли службу после выгрузки: на паузе нет, включённую да */
    private void again() { if (on || Listen.wanted(c())) try { startService(new Intent(this, NcVpn.class).setAction(HOLD)); } catch (Exception ignored) { } }
    void leave() { stopForeground(STOP_FOREGROUND_REMOVE); stopSelf(); }
    void foreground(boolean pause) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= 26) nm.createNotificationChannel(new NotificationChannel("vpn", "Подключение", NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent off = PendingIntent.getService(this, 1, new Intent(this, NcVpn.class).setAction(PAUSE), PendingIntent.FLAG_IMMUTABLE), quit = PendingIntent.getService(this, 3, new Intent(this, NcVpn.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent go = PendingIntent.getForegroundService(this, 2, new Intent(this, NcVpn.class).setAction(START), PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = new Notification.Builder(this, "vpn").setSmallIcon(R.drawable.ic_stat).setContentTitle("Niiiiii Connect").setContentText(pause ? "Пауза" : "Подключено")
                .setContentIntent(open).setOngoing(true).addAction(new Notification.Action.Builder(null, pause ? "Включить" : "Пауза", pause ? go : off).build());
        if (pause) b.addAction(new Notification.Action.Builder(null, "Закрыть", quit).build());
        Notification n = b.build();
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE); else startForeground(1, n);
    }

    /** 1.3.0: пауза запоминается, чтобы после перезагрузки телефона не включиться против воли человека */
    void paused(boolean v) { Core c = Core.get(this); try { if (c.set.optBoolean("paused") != v) { c.set.put("paused", v); c.save(); } } catch (Exception ignored) { } }
    void pauseNote() {
        PendingIntent on = PendingIntent.getForegroundService(this, 2, new Intent(this, NcVpn.class).setAction(START), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        getSystemService(NotificationManager.class).notify(2, new Notification.Builder(this, "vpn").setSmallIcon(R.drawable.ic_stat).setContentTitle("Niiiiii Connect").setContentText("Пауза")
                .setContentIntent(open).addAction(new Notification.Action.Builder(null, "Включить", on).build()).build());
    }

    void start(int id) {
        Core c = Core.get(this);
        try {
            stopCore();
            JSONObject sv = c.server(c.set.optString("line"));
            if (sv == null) throw new Exception("нет серверов: добавьте подписку");
            assets();
            c.rotate("xray.log"); c.rotate("access.log");       // 1.2.0: журналы ядра до 512 КБ, одна прежняя копия
            Libv2ray.initCoreEnv(c.assetDir(sv), "");          // 1.2.0: базы профиля, если обе скачаны, иначе встроенные
            String cfg = c.build(sv).toString();
            if (rebuild && tun != null) { try { tun.close(); } catch (Exception ignored) { } tun = null; }
            rebuild = false;
            if (tun == null) {
                Builder b = new Builder().setSession("Niiiiii Connect").setMtu(1500)
                        .addAddress("172.19.0.1", 30).addRoute("0.0.0.0", 0).addDnsServer("1.1.1.1");
                try { b.addAddress("fdfe:dcba:9876::1", 126).addRoute("::", 0); } catch (Exception ignored) { }
                b.addDisallowedApplication(getPackageName());
                JSONArray direct = c.set.optJSONArray("apps");      // 11.12: «Маршруты» → «Программы»: мимо сервера
                for (int i = 0; direct != null && i < direct.length(); i++) try { b.addDisallowedApplication(direct.getString(i)); } catch (Exception ignored) { }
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
            if (!on) since = System.currentTimeMillis();
            on = true; paused(false); getSystemService(NotificationManager.class).cancel(2); err = ""; Core.note("подключено: " + sv.optString("name"), "w"); c.tell(true);
        } catch (Exception e) {
            err = String.valueOf(e.getMessage()); Core.note("не подключилось: " + err, "e"); on = false;
            if (Listen.wanted(c)) { foreground(true); stop(false); } else { stop(true); stopSelf(id); }
        } finally { busy = false; }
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
    void stop(boolean leave) {
        stopCore();
        if (tun != null) { try { tun.close(); } catch (Exception ignored) { } tun = null; }
        on = false; if (leave) stopForeground(STOP_FOREGROUND_REMOVE);
    }

    @Override public void onRevoke() { WORK.execute(() -> { paused(true); stop(true); c().tell(false); stopSelf(); }); }      // вытеснило другое подключение: само больше не включаться (26.12)
    @Override public void onDestroy() { Listen.stop(); WORK.execute(() -> stop(true)); super.onDestroy(); }
}
