package com.niiiiii.connect;

import android.app.PendingIntent;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.service.quicksettings.TileService;

/** 1.4.0: кнопка в шторке. Состояние читается каждый раз, когда шторку открывают, поэтому не врёт и после того, как телефон закрыл программу */
public class Tile extends TileService {
    private static volatile Tile cur;

    @Override public void onStartListening() { cur = this; Keep.born(this); draw(); }
    @Override public void onStopListening() { if (cur == this) cur = null; }
    @Override public void onDestroy() { if (cur == this) cur = null; super.onDestroy(); }
    static void paint() { final Tile t = cur; if (t != null) new Handler(Looper.getMainLooper()).post(() -> { if (cur == t) t.draw(); }); }

    private void draw() {
        android.service.quicksettings.Tile q = getQsTile(); if (q == null) return;
        boolean on = NcVpn.on, busy = NcVpn.busy; q.setState(on || busy ? android.service.quicksettings.Tile.STATE_ACTIVE : android.service.quicksettings.Tile.STATE_INACTIVE);
        if (Build.VERSION.SDK_INT >= 29) q.setSubtitle(busy ? "Подключение…" : on ? "Подключено" : "Отключено");
        q.updateTile();
    }
    @Override public void onClick() { if (isLocked() && isSecure()) unlockAndRun(this::flip); else flip(); }
    @SuppressWarnings("deprecation") private void flip() {
        try {
            if (Flip.go(this, false)) { draw(); return; }
            Intent i = Flip.ask(this);
            if (Build.VERSION.SDK_INT >= 34) startActivityAndCollapse(PendingIntent.getActivity(this, 5, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT)); else startActivityAndCollapse(i);
        } catch (Exception e) { Core.note("кнопка в шторке: " + e, "e"); draw(); }
    }
}
