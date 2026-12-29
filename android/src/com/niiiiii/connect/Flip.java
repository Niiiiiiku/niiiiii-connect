package com.niiiiii.connect;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

/** 1.4.0: переключатель без окна для виджета, плитки и уведомления. Только своей программе (exported=false), всегда по нажатию человека */
public class Flip extends Activity {
    static final String ON = "on";

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        if (b == null) try { if (!go(this, getIntent().getBooleanExtra(ON, false))) startActivity(ask(this)); } catch (Exception e) { Core.note("переключатель: " + e, "e"); }
        finish(); overridePendingTransition(0, 0);
    }
    static Intent ask(Context c) { return new Intent(c, MainActivity.class).putExtra(Switch.ASK, true).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); }
    /** false — нет сервера или разрешения Android: нужно открыть программу */
    static boolean go(Context c, boolean only) {
        Core k = Core.get(c);
        if (NcVpn.on || NcVpn.busy) { if (!only) c.startService(new Intent(c, NcVpn.class).setAction(NcVpn.PAUSE)); return true; }
        if (k.srvs.length() == 0 || VpnService.prepare(c) != null) return false;      // prepare отбирает подключение у другой программы: здесь человек сам нажал «включить»
        NcVpn.err = ""; NcVpn.busy = true;
        try { c.startForegroundService(new Intent(c, NcVpn.class).setAction(NcVpn.START)); } catch (RuntimeException e) { NcVpn.busy = false; throw e; }
        Keep.show(c); return true;
    }
}
