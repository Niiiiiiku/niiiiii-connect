package com.niiiiii.connect;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** 1.3.2: прозрачный переключатель для кнопки в кабинете: включить или поставить на паузу и сразу вернуться туда, откуда нажали.
 *  niiiiiiswitch://on?t=<время>&d=<метка окна>&s=<подпись>. Подпись — адресом подписки, его знают только сервер и приложение;
 *  чужая или старая ссылка ничего не переключает, а открывает обычное окно */
public class Switch extends Activity {
    static final String ASK = "ask";

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        try {
            Core c = Core.get(this); String how = b != null ? "" : check(c, getIntent().getData());
            if (how == null) startActivity(new Intent(this, MainActivity.class));
            else if (how.equals("on")) {
                if (NcVpn.on) c.tell(true);
                else if (c.srvs.length() == 0 || VpnService.prepare(this) != null) startActivity(new Intent(this, MainActivity.class).putExtra(ASK, true));
                else { Core.note("включено кнопкой кабинета"); startForegroundService(new Intent(this, NcVpn.class).setAction(NcVpn.START)); }
            } else if (how.equals("off")) {
                if (!NcVpn.on && !NcVpn.busy) c.tell(false);
                else { Core.note("пауза кнопкой кабинета"); startService(new Intent(this, NcVpn.class).setAction(NcVpn.PAUSE)); }
            }
        } catch (Exception e) { Core.note("кнопка кабинета: " + e, "e"); }
        finish(); overridePendingTransition(0, 0);
    }

    /** подпись адресом подписки: первые 32 знака HMAC-SHA256 */
    static String mac(String url, String msg) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256"); m.init(new SecretKeySpec(url.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        StringBuilder h = new StringBuilder(); for (byte z : m.doFinal(msg.getBytes(StandardCharsets.UTF_8))) h.append(String.format("%02x", z));
        return h.substring(0, 32);
    }

    /** on, off или null, если ссылка не наша или старше 10 минут */
    static String check(Core c, Uri u) {
        try {
            String how = u.getHost(), t = u.getQueryParameter("t"), d = u.getQueryParameter("d"), s = u.getQueryParameter("s");
            if (!("on".equals(how) || "off".equals(how)) || !t.matches("[0-9]{10}") || !d.matches("[0-9a-f]{8}") || !s.matches("[0-9a-f]{32}")) return null;
            if (Math.abs(System.currentTimeMillis() / 1000 - Long.parseLong(t)) > 600) { Core.note("кнопка кабинета: ссылка устарела или часы телефона сбиты", "w"); return null; }
            for (int i = 0; i < c.subs.length(); i++) {
                JSONObject x = c.subs.optJSONObject(i); String url = x == null ? "" : x.optString("url"); if (!Core.ours(url)) continue;
                if (MessageDigest.isEqual(mac(url, how + "|" + t + "|" + d).getBytes(), s.getBytes())) { c.set.put("tap", d); c.save(); Listen.poke(); return how; }
            }
        } catch (Exception ignored) { }
        return null;
    }
}
