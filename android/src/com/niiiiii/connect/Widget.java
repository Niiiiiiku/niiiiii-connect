package com.niiiiii.connect;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.widget.RemoteViews;

import org.json.JSONObject;

/** 1.4.0: виджет с одной кнопкой. По расписанию не обновляется, чтобы не будить телефон: только когда меняется подключение */
public class Widget extends AppWidgetProvider {
    @Override public void onUpdate(Context c, AppWidgetManager m, int[] ids) { Keep.born(c); draw(c); }

    static void draw(Context c) {
        AppWidgetManager m = AppWidgetManager.getInstance(c); if (m == null) return;
        ComponentName me = new ComponentName(c, Widget.class); if (m.getAppWidgetIds(me).length == 0) return;
        Core k = Core.get(c); JSONObject sv = k.server(k.set.optString("line")), d = Keep.diag; boolean on = NcVpn.on, busy = NcVpn.busy;
        RemoteViews v = new RemoteViews(c.getPackageName(), R.layout.widget);
        v.setTextViewText(R.id.st, busy ? "Подключение…" : on ? "Подключено" : "Отключено");
        v.setTextViewText(R.id.sv, on && d != null ? d.optString("x") : sv == null ? "Откройте приложение" : sv.optString("name"));
        v.setImageViewResource(R.id.bt, on || busy ? R.drawable.widget_on : R.drawable.widget_off); v.setContentDescription(R.id.bt, on ? "Отключить" : "Подключить");
        v.setOnClickPendingIntent(R.id.bt, PendingIntent.getActivity(c, 6, new Intent(c, Flip.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK), PendingIntent.FLAG_IMMUTABLE));
        v.setOnClickPendingIntent(R.id.box, PendingIntent.getActivity(c, 7, new Intent(c, MainActivity.class), PendingIntent.FLAG_IMMUTABLE));
        m.updateAppWidget(me, v);
    }
}
