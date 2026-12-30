// Установщик Niiiiii Connect: программа и ядро лежат внутри (ресурс payload.zip).
// Ставит в %LOCALAPPDATA%\Programs\Niiiiii Connect без прав администратора, делает ярлыки и запись «Установка и удаление программ».
// При обновлении заменяет только файлы программы: подписки и настройки пользователя остаются.
// Setup.exe /uninstall — удаление (его же вызывает Windows из «Программ и компонентов»).
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

static class Setup
{
    const string Name = "Niiiiii Connect", Exe = "NiiiiiiConnect.exe", Key = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\NiiiiiiConnect";
    static string Dir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", Name); } }
    static string StartLnk { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), Name + ".lnk"); } }
    static string DeskLnk { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Name + ".lnk"); } }

    [STAThread]
    static int Main(string[] a)
    {
        Application.EnableVisualStyles();
        bool quiet = a.Contains("/quiet") || a.Contains("/S");
        try
        {
            // 29.12 (T-85): uninstall.exe — копия установщика; двойной щелчок по нему тоже удаляет, а не ставит заново
            var self = Path.GetFileName(Assembly.GetExecutingAssembly().Location);
            if (a.Contains("/uninstall") || string.Equals(self, "uninstall.exe", StringComparison.OrdinalIgnoreCase)) return Uninstall(quiet);
            // 1.1.10: автообновление из программы — /quiet /run [/hidden] [/connect]: после установки запустить её снова
            return Install(quiet, a.Contains("/run") ? (a.Contains("/hidden") ? "--autostart " : "") + (a.Contains("/connect") ? "--connect" : "") : null);
        }
        catch (Exception e) { if (!quiet) Msg("Не получилось: " + e.Message, MessageBoxIcon.Error); return 1; }
    }

    static void Msg(string t, MessageBoxIcon i) { MessageBox.Show(t, Name, MessageBoxButtons.OK, i); }

    static bool CloseApp(bool quiet)
    {
        for (int k = 0; k < 3; k++)
        {
            var ps = Process.GetProcessesByName("NiiiiiiConnect").Where(p => { try { return p.MainModule.FileName.StartsWith(Dir, StringComparison.OrdinalIgnoreCase); } catch { return true; } }).ToList();
            if (ps.Count == 0) return true;
            if (quiet) { foreach (var p in ps) try { if (!p.WaitForExit(k == 0 ? 15000 : 0)) { p.Kill(); p.WaitForExit(5000); } } catch { } continue; }   // сначала даём закрыться самой (вернёт настройки сети)
            if (MessageBox.Show("Niiiiii Connect запущена. Закройте её (значок у часов → Выход) и нажмите «ОК».", Name, MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK) return false;
        }
        return Process.GetProcessesByName("NiiiiiiConnect").Length == 0;
    }

    static int Install(bool quiet, string run)
    {
        var ver = Assembly.GetExecutingAssembly().GetName().Version.ToString(3);
        bool upd = File.Exists(Path.Combine(Dir, Exe));
        if (!quiet && MessageBox.Show((upd ? "Обновить" : "Установить") + " Niiiiii Connect " + ver + "?\n\nПапка: " + Dir, Name, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return 2;
        if (!CloseApp(quiet)) return 2;
        Directory.CreateDirectory(Dir);
        using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
        using (var z = new ZipArchive(s, ZipArchiveMode.Read))
            foreach (var e in z.Entries)
            {
                if (string.IsNullOrEmpty(e.Name)) continue;
                var t = Path.GetFullPath(Path.Combine(Dir, e.FullName));
                if (!t.StartsWith(Dir + "\\", StringComparison.OrdinalIgnoreCase)) continue;
                Directory.CreateDirectory(Path.GetDirectoryName(t));
                for (int i = 0; ; i++)
                    try { e.ExtractToFile(t, true); break; }
                    catch (IOException) { if (i > 20) throw; Thread.Sleep(250); }
            }
        var me = Assembly.GetExecutingAssembly().Location; var un = Path.Combine(Dir, "uninstall.exe");
        if (!string.Equals(me, un, StringComparison.OrdinalIgnoreCase)) File.Copy(me, un, true);
        var app = Path.Combine(Dir, Exe);
        Link(StartLnk, app); if (!upd || File.Exists(DeskLnk)) Link(DeskLnk, app);
        using (var k = Registry.CurrentUser.CreateSubKey(Key))
        {
            k.SetValue("DisplayName", Name); k.SetValue("DisplayVersion", ver); k.SetValue("Publisher", "Niiiiii");
            k.SetValue("DisplayIcon", app); k.SetValue("InstallLocation", Dir);
            k.SetValue("UninstallString", "\"" + un + "\" /uninstall"); k.SetValue("QuietUninstallString", "\"" + un + "\" /uninstall /quiet");
            k.SetValue("NoModify", 1); k.SetValue("NoRepair", 1);
            k.SetValue("EstimatedSize", (int)(new DirectoryInfo(Dir).GetFiles("*", SearchOption.AllDirectories).Sum(f => f.Length) / 1024));
        }
        if (!quiet || run != null) Process.Start(new ProcessStartInfo(app, (run ?? "").Trim()) { WorkingDirectory = Dir });
        return 0;
    }

    static int Uninstall(bool quiet)
    {
        if (!quiet && MessageBox.Show("Удалить Niiiiii Connect вместе с подписками и настройками?", Name, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return 2;
        if (!CloseApp(quiet)) return 2;
        // вернуть прокси Windows и прочее, если программа была включена
        var app = Path.Combine(Dir, Exe);
        if (File.Exists(app)) try { var p = Process.Start(new ProcessStartInfo(app, "--restore") { WorkingDirectory = Dir }); p.WaitForExit(15000); } catch { }
        foreach (var l in new[] { StartLnk, DeskLnk }) try { File.Delete(l); } catch { }
        // голосовой модуль держит открытый Discord: удалить нельзя, а убрать из папки можно
        var vr = Path.Combine(Dir, "dvp\\run");
        if (Directory.Exists(vr)) foreach (var f in Directory.GetFiles(vr, "*.dll")) try { File.Delete(f); } catch { try { File.Move(f, Path.Combine(Path.GetTempPath(), Path.GetFileName(f) + "." + DateTime.Now.Ticks)); } catch { } }
        Registry.CurrentUser.DeleteSubKeyTree(Key, false);
        try { Registry.CurrentUser.DeleteSubKeyTree(@"Software\Classes\niiiiii", false); } catch { }    // ссылки «Подключить» из кабинета
        if (!quiet) Msg("Niiiiii Connect удалена.", MessageBoxIcon.Information);    // до стирания: открытое окно держит uninstall.exe
        // сам себя удалить нельзя: папку убирает cmd после выхода
        var cmd = "/c for /l %i in (1,1,15) do @if exist \"" + Dir + "\" (%SystemRoot%\\System32\\ping.exe -n 2 127.0.0.1 >nul & rd /s /q \"" + Dir + "\")";    // до 15 попыток: файл может быть ещё занят
        Process.Start(new ProcessStartInfo("cmd.exe", cmd) { CreateNoWindow = true, UseShellExecute = false, WorkingDirectory = Path.GetTempPath() });
        return 0;
    }

    // ярлык через IShellLink, без WSH
    [ComImport, Guid("00021401-0000-0000-C000-000000000046")] class ShellLink { }
    [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("000214F9-0000-0000-C000-000000000046")]
    interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder f, int c, IntPtr d, int fl);
        void GetIDList(out IntPtr p); void SetIDList(IntPtr p);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder n, int c);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string n);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder d, int c);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string d);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder a, int c);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string a);
        void GetHotkey(out short h); void SetHotkey(short h);
        void GetShowCmd(out int s); void SetShowCmd(int s);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder p, int c, out int i);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string p, int i);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string p, int r);
        void Resolve(IntPtr h, int f);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string f);
    }
    static void Link(string lnk, string target)
    {
        var l = (IShellLinkW)new ShellLink();
        l.SetPath(target); l.SetWorkingDirectory(Path.GetDirectoryName(target)); l.SetDescription(Name); l.SetIconLocation(target, 0);
        ((System.Runtime.InteropServices.ComTypes.IPersistFile)l).Save(lnk, true);
    }
}
