package com.niiiiii.connect;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;

import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/** 1.3.0: включиться после перезагрузки телефона или обновления программы, если включено «Подключаться при запуске» и человек не ставил паузу */
public class Boot extends BroadcastReceiver {
    static final int KEY_ID = 0x4e56504b;       // метка записи с подпиской внутри файла программы

    @Override public void onReceive(Context c, Intent i) {
        String a = i == null ? null : i.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(a) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)) return;
        try {
            Core core = Core.get(c);
            if (NcVpn.on || core.srvs.length() == 0) return;
            if (!core.set.optBoolean("auto") || core.set.optBoolean("paused")) { if (Listen.wanted(core)) c.startForegroundService(new Intent(c, NcVpn.class).setAction(NcVpn.HOLD)); return; }      // 1.3.3: на паузе — только слушать кнопку кабинета
            if (VpnService.prepare(c) != null) return;
            Core.note("автоподключение после запуска телефона"); c.startForegroundService(new Intent(c, NcVpn.class).setAction(NcVpn.START));
        } catch (Exception e) { Core.note("автоподключение: " + e, "e"); }
    }

    /** подписка, которую сервер вписал в блок подписи скачанного файла (Android незнакомые записи там пропускает); null — обычный файл */
    static String inkey(Context c) {
        try (RandomAccessFile f = new RandomAccessFile(c.getPackageCodePath(), "r")) {
            ByteBuffer e = part(f, f.length() - 22, 22); if (e.getInt(0) != 0x06054b50) return null;
            long cd = e.getInt(16) & 0xffffffffL; ByteBuffer t = part(f, cd - 24, 24); long n = t.getLong(0);
            if (t.getLong(8) != 0x20676953204b5041L || t.getLong(16) != 0x3234206b636f6c42L || n < 24 || n > 1 << 20) return null;     // «APK Sig Block 42»
            ByteBuffer b = part(f, cd - n, (int) n - 24);
            while (b.remaining() >= 12) {
                long k = b.getLong(); if (k < 4 || k > b.remaining()) return null;
                int id = b.getInt(); byte[] v = new byte[(int) k - 4]; b.get(v);
                if (id == KEY_ID && v.length < 500) return new String(v, StandardCharsets.UTF_8);
            }
        } catch (Exception e) { Core.note("ключ в файле программы: " + e, "w"); }
        return null;
    }
    static ByteBuffer part(RandomAccessFile f, long at, int n) throws java.io.IOException { byte[] b = new byte[n]; f.seek(at); f.readFully(b); return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN); }
}
