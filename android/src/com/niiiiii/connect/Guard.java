package com.niiiiii.connect;

import android.app.Service;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.IBinder;

/** 1.4.0 (T-81): поднимает подключение, если телефон закрыл программу. Саму службу подключения Android после этого не перезапускает: он отцепляет её раньше,
 *  чем замечает смерть процесса (проверено на Android 10 и 15), а обычную липкую службу поднимает. Запасной путь — задание раз в 15 минут */
public class Guard extends Service {
    @Override public IBinder onBind(Intent i) { return null; }
    @Override public int onStartCommand(Intent i, int flags, int id) {
        try { NcVpn.fore(this, NcVpn.card(this, false)); } catch (Exception e) { Core.note("сторож без уведомления: " + e, "w"); }      // то же уведомление, что у подключения: иначе Android 10 гасит службу спящей программы
        if (i != null) return START_STICKY;
        Keep.born(this, true); if (raise(this)) return START_STICKY;
        stopForeground(STOP_FOREGROUND_REMOVE); stopSelf(id); return START_NOT_STICKY;
    }
    /** true — подключение есть или включается */
    static boolean raise(Context c) {
        if (NcVpn.on || NcVpn.busy) return true;
        Core k = Core.get(c); if (k.set.optBoolean("paused") || k.srvs.length() == 0 || Keep.otherVpn(c)) return false;      // у другой программы подключение не отбирать
        NcVpn.err = ""; NcVpn.busy = true;
        try { c.startForegroundService(new Intent(c, NcVpn.class).setAction(NcVpn.START)); Core.note("поднимаю подключение"); return true; }
        catch (Exception e) { NcVpn.busy = false; Core.note("поднять подключение не вышло: " + e, "e"); return false; }
    }
    static void arm(Context c, boolean v) {
        try {
            JobScheduler j = c.getSystemService(JobScheduler.class); Intent i = new Intent(c, Guard.class);
            if (!v) { j.cancel(81); c.stopService(i); return; }
            c.startService(i); if (j.getPendingJob(81) == null) j.schedule(new JobInfo.Builder(81, new ComponentName(c, Look.class)).setPeriodic(900_000L).build());
        } catch (Exception e) { Core.note("сторож: " + e, "w"); }
    }
    public static class Look extends JobService {
        @Override public boolean onStartJob(JobParameters p) { Keep.born(this, false); if (!raise(this)) arm(this, false); return false; }
        @Override public boolean onStopJob(JobParameters p) { return false; }
    }
}
