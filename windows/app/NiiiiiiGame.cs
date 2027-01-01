// NiiiiiiConnect.exe — Niiiiii Connect (до 11.12 — NiiiiiiGame.exe, «игровой режим»): клиент для любых подписок без своей
// службы; режимы «Прокси» (по умолчанию) и «TUN» (wintun.dll, права администратора): свой xray.exe (официальный 26.11.9) на 127.0.0.1 (10870 SOCKS5 с UDP, 10871 HTTP, 10872 API статистики; порты
// меняются в настройках) + системный прокси Windows + (по желанию) Discord через discord-voice-proxy. Подписки, ссылки серверов, списки
// и сборка конфига — Core.cs (subs.json, servers.json, lists.json); конфиг запуска — run.json. Закрытие окна — выключение.
// Состояние (PID xray, прежний прокси, ставили ли Discord) — state.json: после сбоя программа при запуске всё возвращает.
// Сборка: app/build.sh (csc из .NET Framework 4.x, C# 5). Окно — app/ui.xaml (ресурс внутри exe).
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using Path = System.Windows.Shapes.Path;
using System.Windows.Data;
using System.Windows.Interop;
using System.Windows.Shell;
using System.Windows.Media.Animation;
using WF = System.Windows.Forms;
using SD = System.Drawing;

[assembly: AssemblyTitle("Niiiiii Connect")]
[assembly: AssemblyProduct("Niiiiii Connect")]
[assembly: AssemblyVersion("1.4.3.0")]

namespace NiiiiiiGame
{
    public class Line : INotifyPropertyChanged
    {
        public string Name { get; set; }
        public string Code { get; set; }
        public string Hint { get; set; }
        public string Group { get; set; }
        public string GroupInfo { get; set; }     // 12.12: тариф или «обновлена …» у подписки — в заголовке группы «Все серверы»
        public ImageSource FlagImage { get; set; }
        public string File, Host, Full, Key, Kind, SubId;
        public List<string> Ends;     // 13.12: все входы сервера, пинг — лучший
        public DateTime RealAt;       // 13.12: когда мерили реальную задержку — быстрый пинг её 10 минут не перезаписывает
        public int Port;
        public bool Lock, Udp;
        string ping = "";
        Brush pb = Ui.Mut;
        public string Ping { get { return ping; } set { ping = value; On("Ping"); } }
        public Brush PingBrush { get { return pb; } set { pb = value; On("PingBrush"); } }
        public event PropertyChangedEventHandler PropertyChanged;
        void On(string p) { var h = PropertyChanged; if (h != null) h(this, new PropertyChangedEventArgs(p)); }
    }

    static class Ui
    {
        // 27.12 (T-65): две темы, цвета из portal/account.css: имя, тёмная, светлая. Карточки прозрачнее, чем на сайте: под окном акрил. Oxx — тонкий слой поверх фона, xx — плотность.
        // ui.xaml берёт их через DynamicResource, код — кистями ниже: при смене темы у кистей меняется цвет, поэтому их не замораживаем
        static readonly string[] Pal = {
            "Base #100E1A #F4F2FA", "Wave #FFFFFF #6656EE", "Fg #EFEDF8 #1D1A27", "Mut #B0A9C9 #575068", "Hint #8F88A8 #6A6380", "Acc #BEB3FF #4C37C4", "Selb #8F7DFF #6656EE", "Good #34C77B #0B6035", "Warn #F2B53A #7A4A00", "Bad #FF9A9A #B0203A",
            "Pop #FC1F1B33 #FCFFFFFF", "Shd #99000000 #4D3A2A66", "ShdC #000000 #8F86B8", "Gl #612D2750 #85FFFFFF", "Pill #592D2750 #66FFFFFF", "Well #590B0913 #80FFFFFF",
            "Line #1FB9ADFF #1C34226E", "Edge #47B9ADFF #4D34226E", "Pline #29B9ADFF #2434226E", "Tint #2B8F7DFF #99DCD4FC", "Tline #598F7DFF #4D6656EE" };
        const string Ov = "0A 0D 0F 12 14 1A 1C 1F 24 26 2E 4D 55 59 7A";
        static readonly Dictionary<string, SolidColorBrush> K = new Dictionary<string, SolidColorBrush>();
        public static bool Light;
        static Ui() { foreach (var p in Colors2()) K[p[0]] = new SolidColorBrush(C(p[1])); Mut = Icon = K["Mut"]; Fg = K["Fg"]; Good = K["Good"]; Warn = K["Warn"]; Bad = K["Bad"]; Edge = K["O4D"]; Sur = K["Gl"]; Ring = K["O2E"]; Acc = K["Acc"]; }
        static IEnumerable<string[]> Colors2() { return Pal.Select(x => x.Split(' ')).Concat(Ov.Split(' ').Select(x => new[] { "O" + x, "#" + x + "BEB0FF", "#" + x + "34226E" })); }
        public static readonly Brush Mut, Fg, Good, Warn, Bad, Edge, Sur, Ring, Acc, Icon;
        public static Brush Key(string k) { return K[k]; }
        public static void Theme(ResourceDictionary r, bool light)
        {
            Light = light;
            foreach (var p in Colors2()) { var c = C(p[light ? 2 : 1]); K[p[0]].Color = c; if (p[0] == "ShdC") r["c_ShdC"] = c; else { var b = new SolidColorBrush(c); b.Freeze(); r["c_" + p[0]] = b; } }
        }
        public static bool SysLight()
        {
            try { using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")) return k != null && Convert.ToInt32(k.GetValue("AppsUseLightTheme", 0)) != 0; } catch { return false; }
        }
        public static Brush Br(string s) { var b = (Brush)new BrushConverter().ConvertFromString(s); b.Freeze(); return b; }
        static Color C(string s) { return (Color)ColorConverter.ConvertFromString(s); }

        // знак Niiiiii VPS: шесть «i» с градиентом на тёмном квадрате (portal/portal.py LOGO, BARS)
        // значок (11.12, по замечанию владельца: тёмный квадрат терялся на панели задач): фон — градиент бренда, знак — белые «i» крупнее
        public static FrameworkElement Logo(double size)
        {
            var g = new Grid { Width = 128, Height = 128, Clip = new RectangleGeometry(new Rect(0, 0, 128, 128), 28.8, 28.8) };
            var bg = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1) };
            bg.GradientStops.Add(new GradientStop(C("#5B4BEA"), 0)); bg.GradientStops.Add(new GradientStop(C("#9A63E6"), .55)); bg.GradientStops.Add(new GradientStop(C("#E27FB8"), 1));
            g.Children.Add(new Rectangle { Fill = bg });
            var marks = Bars(Brushes.White); marks.Effect = new DropShadowEffect { Color = Colors.Black, Opacity = .22, BlurRadius = 6, ShadowDepth = 1.5, Direction = 270 };
            g.Children.Add(marks);
            return new Viewbox { Width = size, Height = size, Child = g };
        }
        // люди (26.12): в центре ближе, по бокам дальше; от центра, верх, низ, радиус головы, ширина — числа из design/mark.py
        static readonly double[][] People = { new[] { -35.5, 43, 85, 5, 8 }, new[] { -23, 36, 92, 6.5, 10.4 }, new[] { -8.4, 28.5, 99.5, 8.2, 13.2 }, new[] { 8.4, 28.5, 99.5, 8.2, 13.2 }, new[] { 23, 36, 92, 6.5, 10.4 }, new[] { 35.5, 43, 85, 5, 8 } };
        public static Canvas Bars(Brush b)
        {
            var c = new Canvas { Width = 128, Height = 128 };
            foreach (var m in People)
            {
                double x = 64 + m[0], r = m[3], t = m[1] + 2.62 * r, w = m[4];
                var e = new Ellipse { Width = r * 2, Height = r * 2, Fill = b }; Canvas.SetLeft(e, x - r); Canvas.SetTop(e, m[1]); c.Children.Add(e);
                var q = new Rectangle { Width = w, Height = m[2] - t, RadiusX = w / 2, RadiusY = w / 2, Fill = b }; Canvas.SetLeft(q, x - w / 2); Canvas.SetTop(q, t); c.Children.Add(q);
            }
            return c;
        }
        // «Волна»: люди по очереди приподнимаются; голова (чётные) — чуть позже и выше тела. on = false — снять анимацию совсем
        public static void Wave(Canvas c, bool on)
        {
            // часы снимаем сами: брошенные BeginAnimation(null) тикают до сборки мусора и тратят процессор (замер 26.12)
            var old = c.Tag as List<System.Windows.Media.Animation.AnimationClock>; if (on == (old != null)) return;
            if (old != null) foreach (var k in old) k.Controller.Remove();
            var run = on ? new List<System.Windows.Media.Animation.AnimationClock>() : null; c.Tag = run;
            for (int i = 0; i < c.Children.Count; i++)
            {
                var t = c.Children[i].RenderTransform as TranslateTransform; if (t == null || t.IsFrozen) c.Children[i].RenderTransform = t = new TranslateTransform();
                if (!on) { t.ApplyAnimationClock(TranslateTransform.YProperty, null); continue; }
                bool head = i % 2 == 0; var ks = new KeySpline(.45, 0, .4, 1); double up = head ? -13 : -8;
                var a = new DoubleAnimationUsingKeyFrames { Duration = TimeSpan.FromSeconds(1.7), RepeatBehavior = RepeatBehavior.Forever, BeginTime = TimeSpan.FromSeconds(i / 2 * .11 + (head ? .05 : 0)) };
                a.KeyFrames.Add(new DiscreteDoubleKeyFrame(0, KeyTime.FromPercent(0))); a.KeyFrames.Add(new SplineDoubleKeyFrame(up, KeyTime.FromPercent(.25), ks));
                a.KeyFrames.Add(new SplineDoubleKeyFrame(0, KeyTime.FromPercent(.55), ks)); a.KeyFrames.Add(new DiscreteDoubleKeyFrame(0, KeyTime.FromPercent(1)));
                var ck = a.CreateClock(); run.Add(ck); t.ApplyAnimationClock(TranslateTransform.YProperty, ck);
            }
        }
        // флаги стран рисуем сами (эмодзи-флаги Windows не показывает); A — «Авто»: глобус на градиенте бренда
        public static ImageSource Flag(string code)
        {
            var g = new DrawingGroup();
            Action<string, double, double, double, double> R = (c, x, y, w, h) => g.Children.Add(new GeometryDrawing(Br(c), null, new RectangleGeometry(new Rect(x, y, w, h))));
            switch (code)
            {
                case "PL": R("#F4F4F6", 0, 0, 30, 10); R("#DC143C", 0, 10, 30, 10); break;
                case "FI": R("#F4F4F6", 0, 0, 30, 20); R("#0A3D8F", 8, 0, 5.4, 20); R("#0A3D8F", 0, 7.3, 30, 5.4); break;
                case "NL": R("#AE1C28", 0, 0, 30, 6.7); R("#F4F4F6", 0, 6.7, 30, 6.6); R("#21468B", 0, 13.3, 30, 6.7); break;
                case "RU": R("#F4F4F6", 0, 0, 30, 6.7); R("#0039A6", 0, 6.7, 30, 6.6); R("#D52B1E", 0, 13.3, 30, 6.7); break;
                case "DE": R("#1A1A1A", 0, 0, 30, 6.7); R("#DD0000", 0, 6.7, 30, 6.6); R("#FFCE00", 0, 13.3, 30, 6.7); break;
                case "EE": R("#0072CE", 0, 0, 30, 6.7); R("#1A1A1A", 0, 6.7, 30, 6.6); R("#F4F4F6", 0, 13.3, 30, 6.7); break;
                case "LT": R("#FDB913", 0, 0, 30, 6.7); R("#006A44", 0, 6.7, 30, 6.6); R("#C1272D", 0, 13.3, 30, 6.7); break;
                case "LV": R("#9E3039", 0, 0, 30, 8); R("#F4F4F6", 0, 8, 30, 4); R("#9E3039", 0, 12, 30, 8); break;
                case "AT": R("#C8102E", 0, 0, 30, 6.7); R("#F4F4F6", 0, 6.7, 30, 6.6); R("#C8102E", 0, 13.3, 30, 6.7); break;
                case "HU": R("#CE2939", 0, 0, 30, 6.7); R("#F4F4F6", 0, 6.7, 30, 6.6); R("#477050", 0, 13.3, 30, 6.7); break;
                case "BG": R("#F4F4F6", 0, 0, 30, 6.7); R("#00966E", 0, 6.7, 30, 6.6); R("#D62612", 0, 13.3, 30, 6.7); break;
                case "UA": R("#0057B7", 0, 0, 30, 10); R("#FFD700", 0, 10, 30, 10); break;
                case "FR": R("#0055A4", 0, 0, 10, 20); R("#F4F4F6", 10, 0, 10, 20); R("#EF4135", 20, 0, 10, 20); break;
                case "IT": R("#009246", 0, 0, 10, 20); R("#F4F4F6", 10, 0, 10, 20); R("#CE2B37", 20, 0, 10, 20); break;
                case "RO": R("#002B7F", 0, 0, 10, 20); R("#FCD116", 10, 0, 10, 20); R("#CE1126", 20, 0, 10, 20); break;
                case "SE": R("#006AA7", 0, 0, 30, 20); R("#FECC00", 8, 0, 4, 20); R("#FECC00", 0, 8, 30, 4); break;
                case "NO": R("#BA0C2F", 0, 0, 30, 20); R("#F4F4F6", 7, 0, 6, 20); R("#F4F4F6", 0, 7, 30, 6); R("#00205B", 8.5, 0, 3, 20); R("#00205B", 0, 8.5, 30, 3); break;
                case "DK": R("#C8102E", 0, 0, 30, 20); R("#F4F4F6", 8, 0, 4, 20); R("#F4F4F6", 0, 8, 30, 4); break;
                case "CH": R("#DA291C", 0, 0, 30, 20); R("#F4F4F6", 13, 4, 4, 12); R("#F4F4F6", 9, 8, 12, 4); break;
                case "JP": R("#F4F4F6", 0, 0, 30, 20); g.Children.Add(new GeometryDrawing(Br("#BC002D"), null, new EllipseGeometry(new Point(15, 10), 5.5, 5.5))); break;
                case "US":
                    for (int i = 0; i < 7; i++) R(i % 2 == 0 ? "#B22234" : "#F4F4F6", 0, i * 20 / 7.0, 30, 20 / 7.0 + .1);
                    R("#3C3B6E", 0, 0, 13, 20 * 4 / 7.0); break;
                case "A": case "":
                default:
                    var lg = new LinearGradientBrush(C("#6656EE"), C("#B8557A"), 35);
                    g.Children.Add(new GeometryDrawing(lg, null, new RectangleGeometry(new Rect(0, 0, 30, 20))));
                    var pen = new Pen(Brushes.White, 1.3);
                    g.Children.Add(new GeometryDrawing(null, pen, new EllipseGeometry(new Point(15, 10), 6.2, 6.2)));
                    g.Children.Add(new GeometryDrawing(null, pen, new EllipseGeometry(new Point(15, 10), 2.6, 6.2)));
                    g.Children.Add(new GeometryDrawing(null, pen, new LineGeometry(new Point(8.8, 10), new Point(21.2, 10))));
                    if (code != null && code.Length == 2 && code != "A")
                    {   // нет своего рисунка: код страны на тёмной плашке
                        g.Children.Clear(); R("#262043", 0, 0, 30, 20);
                        var ft = new FormattedText(code, System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight, new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.Bold, FontStretches.Normal), 10, Brushes.White, 1.0);
                        g.Children.Add(new GeometryDrawing(Br("#B5A8FF"), null, ft.BuildGeometry(new Point(15 - ft.Width / 2, 10 - ft.Height / 2))));
                    }
                    break;
            }
            g.ClipGeometry = new RectangleGeometry(new Rect(0, 0, 30, 20), 4, 4);
            var di = new DrawingImage(g); di.Freeze(); return di;
        }
        public static BitmapSource Render(FrameworkElement el, double w, double h, double scale)
        {
            el.Measure(new Size(w, h)); el.Arrange(new Rect(0, 0, w, h)); el.UpdateLayout();
            var bmp = new RenderTargetBitmap((int)(w * scale), (int)(h * scale), 96 * scale, 96 * scale, PixelFormats.Pbgra32);
            bmp.Render(el); bmp.Freeze(); return bmp;
        }
        public static void Png(BitmapSource b, string path)
        {
            var enc = new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(b));
            using (var f = System.IO.File.Create(path)) enc.Save(f);
        }
    }

    // Рамка окна: WindowChrome (своя шапка, системные тень, скругление и сворачивание). Windows 11 22H2+ с включённой прозрачностью —
    // акрил под окном (DWMWA_SYSTEMBACKDROP_TYPE); Windows 11 21H2 — скругление; Windows 10 — обычное прямоугольное окно со сплошным фоном.
    static class Glass
    {
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int a, ref int v, int s);
        [DllImport("dwmapi.dll")] static extern int DwmExtendFrameIntoClientArea(IntPtr h, ref Margins m);
        struct Margins { public int L, R, T, B; }
        [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int i);
        [DllImport("user32.dll")] static extern int SetWindowLong(IntPtr h, int i, int v);
        [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr a, int x, int y, int cx, int cy, uint f);
        // без WS_DLGFRAME и WS_SYSMENU DWM не рисует сквозь акрил полосу заголовка и свои кнопки; скругление и кромка остаются
        const int Clear = 0x00480000;
        public static int Build()
        {
            try { using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")) return int.Parse(Convert.ToString(k.GetValue("CurrentBuildNumber"))); } catch { return 0; }
        }
        static bool Transparency()
        {
            try { using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")) return k == null || Convert.ToInt32(k.GetValue("EnableTransparency", 1)) != 0; } catch { return true; }
        }
        public static bool Acrylic { get { return Build() >= 22621 && Transparency() && !SystemParameters.HighContrast && RenderCapability.Tier >> 16 >= 2; } }
        public static void Prepare(Window w, bool acrylic)
        {
            WindowChrome.SetWindowChrome(w, new WindowChrome { CaptionHeight = 0, ResizeBorderThickness = new Thickness(6), CornerRadius = new CornerRadius(0),
                GlassFrameThickness = acrylic ? new Thickness(-1) : new Thickness(0, 0, 0, 1), UseAeroCaptionButtons = false });
            if (acrylic) w.Background = Brushes.Transparent;
        }
        // развёрнутое окно без рамки заголовка Windows занимает ровно рабочую область, а не весь экран поверх панели задач
        [StructLayout(LayoutKind.Sequential)] struct Pt { public int X, Y; }
        [StructLayout(LayoutKind.Sequential)] struct MinMax { public Pt R, MaxSize, MaxPos, MinTrack, MaxTrack; }
        [StructLayout(LayoutKind.Sequential)] struct Rc { public int L, T, R, B; }
        [StructLayout(LayoutKind.Sequential)] struct MonInfo { public int Size; public Rc Mon, Work; public int Flags; }
        [DllImport("user32.dll")] static extern IntPtr MonitorFromWindow(IntPtr h, int f);
        [DllImport("user32.dll")] static extern bool GetMonitorInfo(IntPtr m, ref MonInfo i);
        public static IntPtr FitWork(IntPtr h, int msg, IntPtr wp, IntPtr lp, ref bool handled)
        {
            if (msg != 0x24) return IntPtr.Zero;
            var mon = MonitorFromWindow(h, 2); var mi = new MonInfo { Size = Marshal.SizeOf(typeof(MonInfo)) };
            if (mon == IntPtr.Zero || !GetMonitorInfo(mon, ref mi)) return IntPtr.Zero;
            var mm = (MinMax)Marshal.PtrToStructure(lp, typeof(MinMax));
            mm.MaxPos.X = mi.Work.L - mi.Mon.L; mm.MaxPos.Y = mi.Work.T - mi.Mon.T; mm.MaxSize.X = mi.Work.R - mi.Work.L; mm.MaxSize.Y = mi.Work.B - mi.Work.T;
            Marshal.StructureToPtr(mm, lp, true); return IntPtr.Zero;
        }
        // тема рамки и акрила (20), цвет кромки (34, порядок BGR)
        public static void Tone(Window w)
        {
            var h = new WindowInteropHelper(w).Handle; if (h == IntPtr.Zero) return;
            try { int v = Ui.Light ? 0 : 1; DwmSetWindowAttribute(h, 20, ref v, 4); if (Build() >= 22000) { v = Ui.Light ? 0x00E6D6DC : 0x0050303A; DwmSetWindowAttribute(h, 34, ref v, 4); } } catch { }
        }
        public static void Apply(Window w, bool acrylic)
        {
            var h = new WindowInteropHelper(w).Handle; if (h == IntPtr.Zero) return; int b = Build();
            try
            {
                int v; Tone(w); if (b >= 22000) { v = 2; DwmSetWindowAttribute(h, 33, ref v, 4); }      // скругление
                if (acrylic)
                {
                    SetWindowLong(h, -16, GetWindowLong(h, -16) & ~Clear);
                    if (b >= 22000) { v = unchecked((int)0xFFFFFFFE); DwmSetWindowAttribute(h, 35, ref v, 4); }   // без цвета заголовка: иначе с рамкой для изменения размера DWM красит под акрилом полосу акцентным цветом
                    SetWindowPos(h, IntPtr.Zero, 0, 0, 0, 0, 0x0027);                    // SWP_FRAMECHANGED | NOMOVE | NOSIZE | NOZORDER
                    var src = HwndSource.FromHwnd(h); if (src != null) src.CompositionTarget.BackgroundColor = Colors.Transparent;
                    var m = new Margins { L = -1, R = -1, T = -1, B = -1 }; DwmExtendFrameIntoClientArea(h, ref m);
                    v = 3; DwmSetWindowAttribute(h, 38, ref v, 4);                          // акрил
                }
            }
            catch { }
        }
    }

    // переменные HTTP_PROXY / HTTPS_PROXY / NO_PROXY пользователя: их читают программы, которым прокси Windows неведом (Claude Code, git, Python, Node, curl)
    static class EnvProxy
    {
        public static readonly string[] Names = { "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY" };
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageTimeout(IntPtr h, int m, IntPtr w, string l, int f, int t, out IntPtr r);
        public static Dictionary<string, object> Read()
        {
            var d = new Dictionary<string, object>();
            using (var k = Registry.CurrentUser.OpenSubKey("Environment")) foreach (var n in Names) d[n] = k == null ? null : k.GetValue(n, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            return d;
        }
        public static string Url(int port) { return "http://127.0.0.1:" + port; }
        public static void Set(int port)
        {
            using (var k = Registry.CurrentUser.CreateSubKey("Environment")) { k.SetValue("HTTP_PROXY", Url(port)); k.SetValue("HTTPS_PROXY", Url(port)); k.SetValue("NO_PROXY", "localhost,127.0.0.1,::1"); }
            Tell();
        }
        public static bool Ours(int port) { using (var k = Registry.CurrentUser.OpenSubKey("Environment")) return k != null && (k.GetValue("HTTPS_PROXY") as string) == Url(port); }
        public static void Restore(object prev)
        {
            var d = prev as Dictionary<string, object>;
            using (var k = Registry.CurrentUser.CreateSubKey("Environment"))
                foreach (var n in Names)
                {
                    object v = null; if (d != null) d.TryGetValue(n, out v);
                    if (v is string) k.SetValue(n, (string)v); else if (k.GetValue(n) != null) k.DeleteValue(n, false);
                }
            Tell();
        }
        // Проводник и новые программы узнают об изменении без перезахода
        static void Tell() { IntPtr r; SendMessageTimeout((IntPtr)0xFFFF, 0x1A, IntPtr.Zero, "Environment", 2, 3000, out r); }
    }

    static class SysProxy
    {
        const string K = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        [DllImport("wininet.dll")] static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);
        public static Dictionary<string, object> Read()
        {
            using (var k = Registry.CurrentUser.OpenSubKey(K))
            {
                var d = new Dictionary<string, object>();
                d["en"] = Convert.ToInt32(k.GetValue("ProxyEnable", 0)); d["srv"] = Convert.ToString(k.GetValue("ProxyServer", ""));
                d["ovr"] = Convert.ToString(k.GetValue("ProxyOverride", "")); return d;
            }
        }
        public static void Set(int en, string srv, string ovr)
        {
            using (var k = Registry.CurrentUser.OpenSubKey(K, true))
            {
                k.SetValue("ProxyEnable", en, RegistryValueKind.DWord); k.SetValue("ProxyServer", srv ?? ""); k.SetValue("ProxyOverride", ovr ?? "");
            }
            InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
        }
    }

    // discord-voice-proxy v0.2.1 (runetfreedom): DWrite.dll грузит force-proxy.dll в Discord.exe, тот шлёт TCP и UDP в SOCKS5 10870.
    // Ставим в самую новую app-*, убираем из всех (только свои файлы — по хэшу). Запущенный Discord перезапускаем.
    static class Discord
    {
        static readonly string[,] H = { { "DWrite.dll", "E37DCA351CAB8789819CF6CAB818E159B03ABDE93B73D9CE4CD164C3D2203E6E" },
                                        { "force-proxy.dll", "4D0E65B7B482006B5B63E2FBE475EC8AC2D4973CFCEACB546C745F4ECF9E0532" } };
        static string root = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Discord");     // не readonly: проверка подставляет свою папку
        static string Root { get { return root; } }
        static string Sha(string p) { using (var s = SHA256.Create()) using (var f = System.IO.File.OpenRead(p)) return BitConverter.ToString(s.ComputeHash(f)).Replace("-", ""); }
        static List<string> Apps()
        {
            var l = new List<string>();
            if (!Directory.Exists(Root)) return l;
            foreach (var d in Directory.GetDirectories(Root, "app-*")) { Version v; if (Version.TryParse(System.IO.Path.GetFileName(d).Substring(4), out v)) l.Add(d); }
            return l.OrderBy(d => Version.Parse(System.IO.Path.GetFileName(d).Substring(4))).ToList();
        }
        // 31.12 (T-95): новый Discord (Phoenix, без Electron) стоит рядом, в phoenix-*. Библиотеки он берёт только из System32, поэтому прежний
        // модуль не загружает: чат идёт через прокси Windows, а для голоса программа сама загружает nc-voice.dll (см. VoiceLoad); не вышло — TUN
        static string PhxExe()
        {
            try
            {
                if (!Directory.Exists(Root)) return null; string best = null; Version bv = null;
                foreach (var d in Directory.GetDirectories(Root, "phoenix-*"))
                { Version v; var e = System.IO.Path.Combine(d, "Discord.exe"); if (Version.TryParse(System.IO.Path.GetFileName(d).Substring(8), out v) && (bv == null || v > bv) && System.IO.File.Exists(e)) { bv = v; best = e; } }
                return best;
            }
            catch { return null; }
        }
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);
        static string ExePath(int pid)
        {
            var h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return null;     // LIMITED_INFORMATION: видно и Discord с правами администратора
            try { var sb = new StringBuilder(1024); int n = sb.Capacity; return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString() : null; }
            finally { CloseHandle(h); }
        }
        // запущенный Discord из своей папки версии (app-* или phoenix-*); корневой Discord.exe — только запускатель
        static string RunningExe()
        {
            string res = null;
            foreach (var p in Process.GetProcessesByName("Discord"))
                using (p)
                {
                    if (res != null) continue;
                    var f = ExePath(p.Id); if (f != null && InVersion(f)) res = f;
                }
            return res;
        }
        static bool InVersion(string f) { return f.StartsWith(Root + "\\app-", StringComparison.OrdinalIgnoreCase) || IsPhx(f); }
        static bool IsPhx(string f) { return f.StartsWith(Root + "\\phoenix-", StringComparison.OrdinalIgnoreCase); }
        // какой Discord у человека: запущенный, иначе — тот, что запускатель выбрал последним
        public static bool Phoenix()
        {
            if (!Directory.Exists(Root)) return false;
            var f = RunningExe(); if (f != null) return IsPhx(f);
            if (PhxExe() == null) return false; if (Apps().Count == 0) return true;
            try
            {
                using (var s = new FileStream(System.IO.Path.Combine(Root, "updater_launcher.log"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var r = new StreamReader(s))
                {
                    string l, last = ""; while ((l = r.ReadLine()) != null) if (l.StartsWith("selected ")) last = l;
                    return last.IndexOf("\\phoenix-", StringComparison.OrdinalIgnoreCase) >= 0;
                }
            }
            catch { return false; }
        }
        // ---------- голос нового Discord в режиме прокси: nc-voice.dll (исходник — voice/) ----------
        // Работает копия из dvp\run: её держит открытый Discord, а установщику надо менять dvp\nc-voice.dll. Рядом с копией файл с портом:
        // он есть — модуль ведёт голос в наш SOCKS5, нет — обычным путём, поэтому при выключении Discord не перезапускаем
        const string VoiceSha = "84C86ED4E11E801364DAA481B6DBF31E2BDA51B0866BC94B3C920088EF452FDA";
        static string VoiceDir(string src) { return System.IO.Path.Combine(src, "run"); }
        static string VoicePortF(string src) { return System.IO.Path.Combine(VoiceDir(src), "nc-voice.port"); }
        public static void VoiceOff(string src) { try { if (System.IO.File.Exists(VoicePortF(src))) System.IO.File.Delete(VoicePortF(src)); } catch { } }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr LoadLibrary(string f);
        [DllImport("kernel32.dll", CharSet = CharSet.Ansi)] static extern IntPtr GetProcAddress(IntPtr m, string n);
        delegate int VoiceFn(uint pid);
        static VoiceFn voiceLoad, voiceActive;
        static readonly Dictionary<string, int> voiceTry = new Dictionary<string, int>();
        static string voiceErr = "";
        public static string VoiceErr { get { return voiceErr; } }
        static bool VoiceLib(string src)
        {
            if (voiceLoad != null) return true;
            var a = System.IO.Path.Combine(src, "nc-voice.dll");
            if (!System.IO.File.Exists(a) || Sha(a) != VoiceSha) { voiceErr = "файла nc-voice.dll нет или он изменён"; return false; }
            var b = System.IO.Path.Combine(VoiceDir(src), "nc-voice-" + VoiceSha.Substring(0, 8).ToLowerInvariant() + ".dll");
            foreach (var f in Directory.GetFiles(VoiceDir(src), "nc-voice-*.dll")) if (!string.Equals(f, b, StringComparison.OrdinalIgnoreCase)) try { System.IO.File.Delete(f); } catch { }
            if (!System.IO.File.Exists(b) || Sha(b) != VoiceSha) System.IO.File.Copy(a, b, true);
            var m = LoadLibrary(b); if (m == IntPtr.Zero) { voiceErr = "модуль не загрузился, ошибка " + Marshal.GetLastWin32Error(); return false; }
            voiceActive = (VoiceFn)Marshal.GetDelegateForFunctionPointer(GetProcAddress(m, "nc_voice_active"), typeof(VoiceFn));
            voiceLoad = (VoiceFn)Marshal.GetDelegateForFunctionPointer(GetProcAddress(m, "nc_voice_load"), typeof(VoiceFn));
            return true;
        }
        // Загрузить модуль во все процессы нового Discord, где его ещё нет. 0 — Discord закрыт, 1 — работает, 2 — не вышло (причина в VoiceErr)
        public static int VoiceLoad(string src, int port)
        {
            try
            {
                Directory.CreateDirectory(VoiceDir(src)); var pf = VoicePortF(src);
                if (!System.IO.File.Exists(pf) || System.IO.File.ReadAllText(pf).Trim() != port.ToString()) System.IO.File.WriteAllText(pf, port.ToString(), Encoding.ASCII);
                int n = 0; bool bad = false;
                foreach (var name in new[] { "Discord", "discord_media" })
                    foreach (var p in Process.GetProcessesByName(name))
                        using (p)
                        {
                            var f = ExePath(p.Id); if (f == null || !IsPhx(f)) continue;
                            n++; if (!VoiceLib(src)) { bad = true; continue; }
                            if (voiceActive((uint)p.Id) == 1) continue;
                            string key; try { key = p.Id + ":" + p.StartTime.Ticks; } catch { key = p.Id + ":"; }
                            int c; voiceTry.TryGetValue(key, out c); if (c >= 2) { bad = true; continue; }     // не спорим с антивирусом: две попытки на процесс
                            voiceTry[key] = c + 1; int r = voiceLoad((uint)p.Id); if (r == 0 || p.HasExited) continue;
                            voiceErr = r == 2 ? "Discord запущен от имени администратора" : "Windows не дала загрузить модуль, шаг " + r;
                            if (c + 1 >= 2) bad = true;
                        }
                return n == 0 ? 0 : bad ? 2 : 1;
            }
            catch (Exception e) { voiceErr = e.Message; return 2; }
        }
        static readonly HashSet<string> kept = new HashSet<string>();
        static bool Good(string src)
        {
            for (int i = 0; i < 2; i++) { var p = System.IO.Path.Combine(src, H[i, 0]); if (!System.IO.File.Exists(p) || Sha(p) != H[i, 1]) return false; }
            return true;
        }
        static bool Has(string dir)
        {
            for (int i = 0; i < 2; i++) if (!System.IO.File.Exists(System.IO.Path.Combine(dir, H[i, 0]))) return false;
            return System.IO.File.Exists(System.IO.Path.Combine(dir, "proxy.txt"));
        }
        // прежний Discord обновился при включённой программе: в новую app-* кладём модуль заранее, пока её не запустили.
        // null — всё на месте; "ok" — положили; "restart" — положили, но Discord уже работает из этой папки без модуля
        public static string Keep(string src, int port)
        {
            try
            {
                var apps = Apps(); if (apps.Count == 0) return null;
                var t = apps[apps.Count - 1]; var exe = System.IO.Path.Combine(t, "Discord.exe");
                if (Has(t) || !System.IO.File.Exists(exe) || (DateTime.Now - Directory.GetLastWriteTime(t)).TotalSeconds < 20) return null;     // ещё распаковывается
                if (!Good(src) || !kept.Add(t)) return null;     // одна попытка на папку: если файлы убирает антивирус, не спорим с ним
                Put(src, t, port); var run = RunningExe();
                return run != null && run.StartsWith(t + "\\", StringComparison.OrdinalIgnoreCase) ? "restart" : "ok";
            }
            catch { return null; }
        }
        static void Put(string src, string t, int port)
        {
            for (int i = 0; i < 2; i++) System.IO.File.Copy(System.IO.Path.Combine(src, H[i, 0]), System.IO.Path.Combine(t, H[i, 0]), true);
            System.IO.File.WriteAllText(System.IO.Path.Combine(t, "proxy.txt"), "SOCKS5_PROXY_ADDRESS=127.0.0.1\r\nSOCKS5_PROXY_PORT=" + port, Encoding.ASCII);
        }
        public static bool Installed() { return Directory.Exists(Root) && (Apps().Count > 0 || PhxExe() != null); }
        public static string Exe() { var x = PhxExe(); var a = Apps(); return x != null && (a.Count == 0 || Phoenix()) ? x : a.Count == 0 ? null : System.IO.Path.Combine(a[a.Count - 1], "Discord.exe"); }
        public static bool Mine(string path) { return path != null && path.StartsWith(Root + "\\", StringComparison.OrdinalIgnoreCase); }
        public static bool Running() { return Process.GetProcessesByName("Discord").Length > 0; }
        static bool Stop()
        {
            var ps = Process.GetProcessesByName("Discord"); if (ps.Length == 0) return false;
            foreach (var p in ps) { try { p.Kill(); } catch { } }
            for (int i = 0; i < 30 && Process.GetProcessesByName("Discord").Length > 0; i++) Thread.Sleep(100);
            Thread.Sleep(300); return true;
        }
        public static void Start()
        {
            // из программы с правами администратора (TUN) Discord запускаем через Проводник, по ярлыку — без повышенных прав
            var lnk = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), @"Discord Inc\Discord.lnk");
            bool adm; try { adm = new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator); } catch { adm = false; }
            if (adm && System.IO.File.Exists(lnk)) { try { Process.Start("explorer.exe", "\"" + lnk + "\""); } catch { } return; }
            // запускатель сам выбирает прежний или новый Discord, а Update.exe знает только прежний
            var la = System.IO.Path.Combine(Root, "Discord.exe"); if (!System.IO.File.Exists(la)) la = System.IO.Path.Combine(Root, "Update.exe");
            try { Process.Start(new ProcessStartInfo(la, "--processStart Discord.exe") { UseShellExecute = false, WorkingDirectory = Root }); } catch { }
        }
        public static string On(string src, int port)
        {
            var apps = Apps();
            if (Phoenix())
            {   // модуль загрузим, когда откроется (DcWatch), а перезапуск нужен: Discord возьмёт прокси Windows. В прежний кладём заранее: вдруг человек на него вернётся
                bool was = Stop();
                try { if (apps.Count > 0 && Good(src)) Put(src, apps[apps.Count - 1], port); } catch { }
                if (was) Start(); return null;
            }
            if (apps.Count == 0) return "Discord не найден";
            for (int i = 0; i < 2; i++) { var p = System.IO.Path.Combine(src, H[i, 0]); if (!System.IO.File.Exists(p) || Sha(p) != H[i, 1]) return "файл " + H[i, 0] + " изменён, Discord не трогаю"; }
            foreach (var a in apps) try { Sweep(a); } catch { }
            bool run = Stop(); var t = apps[apps.Count - 1];
            try { Put(src, t, port); }
            catch (Exception e) { if (run) Start(); return "Discord: " + e.Message; }
            if (run) Start(); return null;
        }
        // 11.12: при выключении Discord не перезапускаем. Загруженную DLL удалить нельзя, но можно переименовать:
        // запущенный Discord остаётся как есть (без программы у него не будет связи до перезапуска), следующий запуск — напрямую
        public static void Off()
        {
            var apps = Apps(); if (apps.Count == 0) return;
            foreach (var a in apps)
            {
                Sweep(a);
                for (int i = 0; i < 2; i++)
                {
                    var p = System.IO.Path.Combine(a, H[i, 0]);
                    try
                    {
                        if (!System.IO.File.Exists(p) || Sha(p) != H[i, 1]) continue;
                        try { System.IO.File.Delete(p); }
                        catch { System.IO.File.Move(p, p + ".old-" + DateTime.Now.Ticks); }
                    }
                    catch { }
                }
                var px = System.IO.Path.Combine(a, "proxy.txt");
                try { if (System.IO.File.Exists(px) && System.IO.File.ReadAllText(px).Contains("127.0.0.1")) System.IO.File.Delete(px); } catch { }
            }
        }
        // переименованные при выключении копии: удалить, когда Discord их уже не держит
        static void Sweep(string a)
        {
            for (int i = 0; i < 2; i++)
                foreach (var f in Directory.GetFiles(a, H[i, 0] + ".old-*")) { try { System.IO.File.Delete(f); } catch { } }
        }
    }

    public class App : Application
    {
        [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
        [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int c);
        [STAThread]
        public static void Main(string[] a)
        {
            // TLS 1.2/1.3 для всех проверок с самого начала: раньше его включала только кнопка проверки снизу, и самопроверка
            // сразу после подключения падала на ya.ru и chatgpt.com с SecureChannelFailure («Нет связи», потом само проходило)
            try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)(3072 | 12288); } catch { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12; }
            int ic = Array.IndexOf(a, "--icon"); if (ic >= 0) { Ctl.Ico(a[ic + 1]); return; }
            bool shot = Array.IndexOf(a, "--shot") >= 0 || Array.IndexOf(a, "--look") >= 0, created;
            if (Array.IndexOf(a, "--restore") >= 0)
            {   // RunOnce после сбоя или отключения питания: вернуть настройки Windows, если сама программа не запущена
                using (var g = new Mutex(false, "NiiiiiiGameMode"))
                {
                    bool got; try { got = g.WaitOne(0); } catch (AbandonedMutexException) { got = true; }
                    if (got) { Ctl.RestoreAll(); g.ReleaseMutex(); }
                }
                return;
            }
            var m = new Mutex(true, shot ? "NiiiiiiGameShot" + Process.GetCurrentProcess().Id : "NiiiiiiGameMode", out created);
            if (!created && (Array.IndexOf(a, "--autostart") >= 0 || Array.IndexOf(a, "--elevated") >= 0)) { try { created = m.WaitOne(20000); } catch (AbandonedMutexException) { created = true; } }   // при входе может ещё идти --restore
            if (!created)
            {
                var dl = Ctl.DeepUrl(a);
                if (dl != null) try { System.IO.File.WriteAllText(System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "add-link.txt"), dl); } catch { }
                var me = Process.GetCurrentProcess();
                foreach (var p in Process.GetProcessesByName(me.ProcessName))
                    if (p.Id != me.Id && p.MainWindowHandle != IntPtr.Zero) { ShowWindow(p.MainWindowHandle, 9); SetForegroundWindow(p.MainWindowHandle); }
                return;
            }
            var app = new App(); app.ShutdownMode = ShutdownMode.OnMainWindowClose;
            var c = new Ctl(a, app); app.Run(c.W); GC.KeepAlive(m);
        }
    }

    public class AppView
    {
        public AppRule R { get; set; }
        public bool Dc { get; set; }
        public string Name { get; set; }
        public string Hint { get; set; }
        public Brush ModeBrush { get; set; }
        public ImageSource Icon { get; set; }
    }

    class CfgError : Exception { public CfgError(string m) : base(m) { } }

    public class SubView : INotifyPropertyChanged
    {
        public string Id { get; set; }
        public string Name { get; set; }
        string info = "";
        public string Info { get { return info; } set { info = value; On("Info"); } }
        public string Info2 { get; set; }
        public Brush Info2Brush { get; set; }
        public Visibility Info2Vis { get; set; }
        public Visibility BarVis { get; set; }
        public Visibility WebVis { get; set; }
        public Visibility UpdVis { get; set; }
        public GridLength UsedW { get; set; }
        public GridLength FreeW { get; set; }
        bool confirm;
        public bool Confirm { get { return confirm; } set { confirm = value; On("DelVis"); On("YesVis"); } }
        public Visibility DelVis { get { return confirm ? Visibility.Collapsed : Visibility.Visible; } }
        public Visibility YesVis { get { return confirm ? Visibility.Visible : Visibility.Collapsed; } }
        public SubView() { Info2 = ""; Info2Brush = Ui.Mut; Info2Vis = BarVis = Visibility.Collapsed; UsedW = FreeW = new GridLength(1, GridUnitType.Star); }
        public void Busy() { Info = "обновление…"; }
        public event PropertyChangedEventHandler PropertyChanged;
        void On(string p) { var h = PropertyChanged; if (h != null) h(this, new PropertyChangedEventArgs(p)); }
    }

    class Ctl
    {
        public Window W;
        readonly string Dir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'), Py = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Python\bin\python.exe");
        string StateF { get { return P("state.json"); } }
        string SetF { get { return P("settings.json"); } }
        string P(string n) { return System.IO.Path.Combine(Dir, n); }
        readonly JavaScriptSerializer J = new JavaScriptSerializer();
        readonly ObservableCollection<Line> Lines = new ObservableCollection<Line>();
        readonly List<LogItem> Events = new List<LogItem>();      // 1.2.0: последние 500 записей программы (уровень, источник)
        readonly string[] Args;
        Process xr; bool on, busy, closing, loading, shot, look; DateTime since; long total, tick; string exitInfo = "—";
        Grid PowerBtn, TitleBar, StatsBox, Sheet; Ellipse PowerGlow, PowerBg; Path PowerIcon;
        TextBlock StatusText, SubText, SpDown, SpUp, SpTotal, ExitText, ExitMs, IncyText, ExitSubPre, ExitSubText; DockPanel ExitSub;
        Border IncyBanner, QuickEmpty, SheetPanel; ListBox LinesList, QuickList; CheckBox OptAuto, OptStart; bool dcWant; TextBox LogBox, SearchBox;
        FrameworkElement PageMain, PageLines, PageSubs, PageLists, PageSet, SetGenPane, SetNetPane, LogPane, CurPage;
        RadioButton SetGenTab, SetNetTab, SetLogTab;
        Store St; readonly ObservableCollection<SubView> SubViews = new ObservableCollection<SubView>(); ItemsControl SubsList;
        TextBox AddBox, ListText; TextBlock AddHint, ModeHint, ListHint, LinesEmpty, SheetTitle; Button AddBtn, UpdAllBtn, ImportBtn, ListSave;
        RadioButton ListProxy, ListDirect, ListBlock, RtSitesTab, RtAppsTab; CheckBox OptEnvProxy, OptTun, OptGames; ListBox AppsList;
        readonly ObservableCollection<AppView> Apps = new ObservableCollection<AppView>(); readonly Dictionary<string, ImageSource> icons = new Dictionary<string, ImageSource>(StringComparer.OrdinalIgnoreCase);
 string listShown = "proxy"; bool updating; DateTime applyAt = DateTime.MaxValue;
        Button CheckBtn, PingBtn, ReloadBtn;
        Viewbox PowerWave; Canvas WaveMen; bool spin; ScaleTransform PowerScale; TextBlock ChipModeText;
        Image ExitFlag; Path ChartFill, ChartDown, ChartUp; Grid Chart; CheckBox OptTray; TranslateTransform SheetMove;
        readonly List<double> HistDown = new List<double>(), HistUp = new List<double>();
        WF.NotifyIcon Tray; MenuItem TrayToggle; ContextMenu TrayMenu; bool discordOn, acrylic;
        Dictionary<string, object> S = new Dictionary<string, object>();

        T F<T>(string n) where T : class { return W.FindName(n) as T; }

        public Ctl(string[] a, Application app)
        {
            Args = a; look = Array.IndexOf(a, "--look") >= 0; shot = Array.IndexOf(a, "--shot") >= 0 || look;
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("ui.xaml")) W = (Window)XamlReader.Load(s);
            // стили — в ресурсы приложения: так они действуют и во всплывающих меню, подсказках и меню значка у часов
            var rd = W.Resources; W.Resources = new ResourceDictionary(); app.Resources = rd;
            LoadSettings(); int ta = Array.IndexOf(a, "--theme"); if (ta >= 0) S["theme"] = a[ta + 1];
            PowerBtn = F<Grid>("PowerBtn"); TitleBar = F<Grid>("TitleBar"); PowerGlow = F<Ellipse>("PowerGlow"); PowerBg = F<Ellipse>("PowerBg");
            PowerIcon = F<Path>("PowerIcon"); StatusText = F<TextBlock>("StatusText"); SubText = F<TextBlock>("SubText"); SpDown = F<TextBlock>("SpDown"); SpUp = F<TextBlock>("SpUp");
            SpTotal = F<TextBlock>("SpTotal"); ExitText = F<TextBlock>("ExitText"); ExitMs = F<TextBlock>("ExitMs"); IncyText = F<TextBlock>("IncyText"); IncyBanner = F<Border>("IncyBanner");
            LinesList = F<ListBox>("LinesList"); QuickList = F<ListBox>("QuickList"); QuickEmpty = F<Border>("QuickEmpty"); OptAuto = F<CheckBox>("OptAuto");
            OptStart = F<CheckBox>("OptStart"); LogBox = F<TextBox>("LogBox"); SearchBox = F<TextBox>("SearchBox"); StatsBox = F<Grid>("Stats");
            PageMain = F<FrameworkElement>("PageMain"); PageLines = F<FrameworkElement>("PageLines"); PageSet = F<FrameworkElement>("PageSet"); CheckBtn = F<Button>("CheckBtn");
            PageSubs = F<FrameworkElement>("PageSubs"); PageLists = F<FrameworkElement>("PageLists"); SetGenPane = F<FrameworkElement>("SetGenPane"); SetNetPane = F<FrameworkElement>("SetNetPane");
            LogPane = F<FrameworkElement>("LogPane"); SetGenTab = F<RadioButton>("SetGenTab"); SetNetTab = F<RadioButton>("SetNetTab"); SetLogTab = F<RadioButton>("SetLogTab");
            SubsList = F<ItemsControl>("SubsList"); AddBox = F<TextBox>("AddBox"); ListText = F<TextBox>("ListText"); AddHint = F<TextBlock>("AddHint");
            ModeHint = F<TextBlock>("ModeHint"); ListHint = F<TextBlock>("ListHint"); LinesEmpty = F<TextBlock>("LinesEmpty"); AddBtn = F<Button>("AddBtn");
            UpdAllBtn = F<Button>("UpdAllBtn"); ImportBtn = F<Button>("ImportBtn"); ListSave = F<Button>("ListSave");
            RtSitesTab = F<RadioButton>("RtSitesTab"); RtAppsTab = F<RadioButton>("RtAppsTab"); OptEnvProxy = F<CheckBox>("OptEnvProxy"); OptTun = F<CheckBox>("OptTun"); OptGames = F<CheckBox>("OptGames"); AppsList = F<ListBox>("AppsList");
            ListProxy = F<RadioButton>("ListProxy"); ListDirect = F<RadioButton>("ListDirect"); ListBlock = F<RadioButton>("ListBlock");
            PingBtn = F<Button>("PingBtn"); ReloadBtn = F<Button>("ReloadBtn"); Sheet = F<Grid>("Sheet"); SheetPanel = F<Border>("SheetPanel"); SheetTitle = F<TextBlock>("SheetTitle");
            SheetMove = F<TranslateTransform>("SheetMove");
            PowerWave = F<Viewbox>("PowerWave"); PowerWave.Child = WaveMen = Ui.Bars(Ui.Key("Wave")); PowerScale = F<ScaleTransform>("PowerScale");
            ChipModeText = F<TextBlock>("ChipModeText");
            ExitFlag = F<Image>("ExitFlag"); ExitSub = F<DockPanel>("ExitSub"); ExitSubPre = F<TextBlock>("ExitSubPre"); ExitSubText = F<TextBlock>("ExitSubText");
            ChartFill = F<Path>("ChartFill"); ChartDown = F<Path>("ChartDown"); ChartUp = F<Path>("ChartUp"); Chart = F<Grid>("Chart"); OptTray = F<CheckBox>("OptTray");
            CurPage = PageMain;

            // окно: рамка и фон под версию Windows; высота — не больше рабочей области (ноутбуки с масштабом 125–150 %)
            acrylic = (!shot || look) && Array.IndexOf(a, "--noglass") < 0 && Glass.Acrylic;
            Glass.Prepare(W, acrylic);
            glow = new Glow(W, F<Border>("Root"), F<Image>("GlowImg")); Theme(true);
            Microsoft.Win32.SystemEvents.UserPreferenceChanged += (s, e) => { if (e.Category == Microsoft.Win32.UserPreferenceCategory.General || e.Category == Microsoft.Win32.UserPreferenceCategory.VisualStyle) W.Dispatcher.BeginInvoke((Action)(() => Theme(false))); };
            F<Button>("ThmBtn").Click += (s, e) => PickTheme(Ui.Light == Ui.SysLight() ? (Ui.Light ? "dark" : "light") : "");
            F<RadioButton>("ThmSys").Click += (s, e) => PickTheme(""); F<RadioButton>("ThmLight").Click += (s, e) => PickTheme("light"); F<RadioButton>("ThmDark").Click += (s, e) => PickTheme("dark");
            W.SourceInitialized += (s, e) => Glass.Apply(W, acrylic);
            // 11.12: после перезагрузки окно из автозапуска (спрятано в значок до первой отрисовки, видеокарта ещё не готова) показывалось пустым —
            // при каждом показе и разворачивании окно заново накладывает подложку и перерисовывается (сдвиг ширины на 1 пиксель пересоздаёт картинку)
            W.IsVisibleChanged += (s, e) => { if (W.IsVisible) Repaint(acrylic); Wave(); };
            W.StateChanged += (s, e) => { if (W.WindowState != WindowState.Minimized && W.IsVisible) Repaint(acrylic); Wave(); };
            // 12.12 (владелец: «после сна снова окно прозрачное, надо заново открывать через трей»): окно, открытое во время сна, блокировки
            // или смены экрана, видеокарта теряет, а показа заново нет — перерисовываем, как при открытии из значка: сразу, через 2 и 6 секунд
            Action wake = () => { foreach (var ms in new[] { 300, 2000, 6000 }) Task.Delay(ms).ContinueWith(_ => Repaint(acrylic)); };
            Microsoft.Win32.SystemEvents.PowerModeChanged += (s, e) => { if (e.Mode == Microsoft.Win32.PowerModes.Resume) wake(); };
            Microsoft.Win32.SystemEvents.SessionSwitch += (s, e) => { if (e.Reason == Microsoft.Win32.SessionSwitchReason.SessionUnlock || e.Reason == Microsoft.Win32.SessionSwitchReason.ConsoleConnect) wake(); };
            Microsoft.Win32.SystemEvents.DisplaySettingsChanged += (s, e) => wake();
            var wa = SystemParameters.WorkArea; if (W.Height > wa.Height - 12) W.Height = Math.Max(W.MinHeight, wa.Height - 12);
            F<TextBlock>("VerText").Text = "Версия " + Assembly.GetExecutingAssembly().GetName().Version.ToString(3) + " · ядро Xray " + XrayVer();

            F<ContentControl>("LogoHost").Content = Ui.Logo(26);
            W.Icon = Ui.Render(Ui.Logo(64), 64, 64, 1);
            TitleBar.MouseLeftButtonDown += (s, e) => { if (e.ClickCount == 2) MaxToggle(); else try { W.DragMove(); } catch { } };
            F<Button>("MaxBtn").Click += (s, e) => MaxToggle();
            W.StateChanged += (s, e) => { var b = F<Button>("MaxBtn"); bool mx = W.WindowState == WindowState.Maximized; b.Content = mx ? "\uE923" : "\uE922"; b.ToolTip = mx ? "Восстановить" : "Развернуть"; };
            W.SourceInitialized += (s, e) => { var src = HwndSource.FromHwnd(new WindowInteropHelper(W).Handle); if (src != null) src.AddHook(Glass.FitWork); };
            W.PreviewMouseWheel += Wheel;
            F<Button>("MinBtn").Click += (s, e) => { if (OptTray.IsChecked == true && !shot) W.Hide(); else W.WindowState = WindowState.Minimized; };
            F<Button>("CloseBtn").Click += (s, e) => W.Close();
            F<Button>("SetBtn").Click += (s, e) => Go(PageSet);
            foreach (var n in new[] { "CabBtn", "CabHintBtn" }) F<Button>(n).Click += (s, e) => { try { var u = CabUrl(((Button)s).Name == "CabHintBtn"); if (u != "") Process.Start(u); } catch { } };
            F<Button>("BackBtn").Click += (s, e) => Back();
            W.PreviewKeyDown += (s, e) => { if (e.Key == Key.Escape) { if (Sheet.Visibility == Visibility.Visible) CloseSheet(); else if (CurPage != PageMain) Back(); } };
            W.PreviewMouseDown += (s, e) => { if (e.ChangedButton == MouseButton.XButton1 && CurPage != PageMain) Back(); };
            PowerBtn.MouseEnter += (s, e) => Scale(1.03); PowerBtn.MouseLeave += (s, e) => Scale(1);
            PowerBtn.MouseLeftButtonDown += (s, e) => Scale(0.97);
            PowerBtn.MouseLeftButtonUp += (s, e) => { Scale(1.03); if (on) Disconnect(); else Connect(); };
            F<Button>("FolderBtn").Click += (s, e) => Process.Start("explorer.exe", "\"" + Dir + "\"");
            WireRoutes();
            W.Closing += (s, e) => { closing = true; if (!shot) Shutdown(); };
            // пинг обновляется сам раз в 45 с, пока окно открыто
            var pt = new DispatcherTimer { Interval = TimeSpan.FromSeconds(45) };
            pt.Tick += (s, e) => { if (!shot && W.IsVisible && W.WindowState != WindowState.Minimized && !busy) { PingAll(true); if (on && dead) Check(); if (F<Border>("RestartBanner").Visibility == Visibility.Visible) ShowStale(); } }; pt.Start();
            if (!shot) Boost(Process.GetCurrentProcess(), ProcessPriorityClass.AboveNormal);
            app.SessionEnding += (s, e) => { closing = true; Shutdown(); };
            foreach (var t in new[] { SetGenTab, SetNetTab, SetLogTab }) t.Checked += (s, e) => SetPane();
            CheckBtn.Click += (s, e) => Check();
            PingBtn.Click += (s, e) => RealDelayAll(); F<Button>("QuickPing").Click += (s, e) => RealDelayAll();
            ReloadBtn.Click += (s, e) => UpdateSubs(true, null);
            F<Button>("AllBtn").Click += (s, e) => Go(PageLines);
            F<Button>("SubsBtn").Click += (s, e) => { Go(PageSubs); prevLines = true; };
            // 12.12 (владелец: «добавить управление подписками и серверами в все серверы»): «⋯» у подписки и правая кнопка на сервере
            LinesList.AddHandler(Button.ClickEvent, new RoutedEventHandler((s, e) => { var b = e.OriginalSource as Button; if (b != null && b.Uid == "grpmore") { e.Handled = true; GroupMenu(b, b.Tag as string); } }));
            LinesList.PreviewMouseRightButtonUp += (s, e) => { var it = ItemsControl.ContainerFromElement(LinesList, e.OriginalSource as DependencyObject) as ListBoxItem; if (it != null && it.DataContext is Line) { e.Handled = true; LineMenu(it, (Line)it.DataContext); } };
            F<Button>("AddMenuBtn").Click += (s, e) => AddMenu((Button)s);
            F<Button>("FirstAddBtn").Click += (s, e) => AddMenu((Button)s);
            F<Button>("SubsAddBtn").Click += (s, e) => OpenSheet(null);
            F<Button>("ModePill").Click += (s, e) => ModeMenu((Button)s);
            F<Button>("SheetClose").Click += (s, e) => CloseSheet();
            F<Border>("SheetDim").MouseLeftButtonDown += (s, e) => CloseSheet();
            F<Button>("PasteBtn").Click += (s, e) => { try { if (Clipboard.ContainsText()) { AddBox.Text = Clipboard.GetText().Trim(); AddBox.Focus(); AddBox.CaretIndex = AddBox.Text.Length; } } catch { } };
            St = new Store(Dir);
            SubsList.ItemsSource = SubViews;
            SubsList.AddHandler(Button.ClickEvent, new RoutedEventHandler(SubClick));
            AddBtn.Click += (s, e) => Add();
            AddBox.PreviewKeyDown += (s, e) => { if (e.Key == Key.Enter && Keyboard.Modifiers == ModifierKeys.Control) { e.Handled = true; Add(); } };
            UpdAllBtn.Click += (s, e) => UpdateSubs(true, null);
            ImportBtn.Click += (s, e) => ImportIncy(true);
            ImportBtn.Visibility = IncyImportable() ? Visibility.Visible : Visibility.Collapsed;
            foreach (var r in new[] { ListProxy, ListDirect, ListBlock }) r.Checked += (s, e) => ShowList();
            ListSave.Click += (s, e) => SaveList();
            foreach (var t in new[] { RtSitesTab, RtAppsTab }) t.Checked += (s, e) => RtPane();
            OptEnvProxy.Click += (s, e) => SetEnvProxy(OptEnvProxy.IsChecked == true);
            F<Button>("RestartBtn").Click += (s, e) => RestartStale();
            F<Button>("RestartClose").Click += (s, e) => { staleOff = true; F<Border>("RestartBanner").Visibility = Visibility.Collapsed; };
            F<Button>("PhxYes").Click += (s, e) => { F<Border>("PhxBanner").Visibility = Visibility.Collapsed; OptTun.IsChecked = true; SetTun(true); };
            F<Button>("PhxNo").Click += (s, e) => { S["phxNo"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(); SaveSettings(); ShowPhx(); };
            F<Button>("UpdYes").Click += (s, e) => UpdInstall();
            F<Button>("UpdNo").Click += (s, e) => { F<Border>("UpdBanner").Visibility = Visibility.Collapsed; Note("обновление " + updVer + " отложено"); F<TextBlock>("UpdRes").Text = "Версия " + updVer + " скачана. Установить можно здесь"; };
            F<Button>("PlanBtn").Click += (s, e) => { try { if (planUrl != null) Process.Start(planUrl); } catch { } };
            F<Button>("OtherClose").Click += (s, e) => { otherHidden = otherKey; F<Border>("OtherBanner").Visibility = Visibility.Collapsed; };
            OptGames.Click += (s, e) => { S["games"] = OptGames.IsChecked == true; SaveSettings(); Note("игры напрямую: " + (OptGames.IsChecked == true ? "вкл" : "выкл")); ApplySoon(); };
            AppsList.ItemsSource = Apps;
            F<Button>("AppAddBtn").Click += (s, e) => AppAddMenu(F<Button>("AppAddBtn"));
            AppsList.AddHandler(Button.ClickEvent, new RoutedEventHandler((s, e) =>
            {
                var b = e.OriginalSource as Button; var v = b != null ? b.DataContext as AppView : null; if (v == null) return;
                if (Convert.ToString(b.Tag) == "run") { if (v.Dc) LaunchDiscord(); else Launch(v.R); } else AppMenu(b, v);
            }));
            AppsList.SelectionChanged += (s, e) =>
            {
                var v = AppsList.SelectedItem as AppView; if (v == null) return;
                var c = AppsList.ItemContainerGenerator.ContainerFromItem(v) as FrameworkElement; AppsList.SelectedIndex = -1; AppMenu(c ?? AppsList, v);
            };
            if (St.L.Apps.RemoveAll(x => Discord.Mine(x.Path)) > 0 && !shot) St.Save();   // Discord — своя строка, обычная не нужна
            ListText.TextChanged += (s, e) => { if (!loading) ListHint.Text = "Есть несохранённые изменения"; };
            LinesList.ItemsSource = Lines;
            LinesList.SelectionChanged += (s, e) => LineChanged();
            qv = new ListCollectionView(Lines); qv.GroupDescriptions.Add(new PropertyGroupDescription("Group")); qv.CustomSort = new SelFirst(Selected, Lines); QuickList.ItemsSource = qv;
            QuickList.SelectionChanged += (s, e) => { if (!loading && QuickList.SelectedItem != null && LinesList.SelectedItem != QuickList.SelectedItem) LinesList.SelectedItem = QuickList.SelectedItem; };
            // выбор в полном списке возвращает на главный экран
            LinesList.PreviewMouseLeftButtonUp += async (s, e) =>
            {
                if (CurPage == PageLines && ItemsControl.ContainerFromElement(LinesList, e.OriginalSource as DependencyObject) is ListBoxItem) { await Task.Delay(160); if (CurPage == PageLines) Back(); }
            };
            SearchBox.TextChanged += (s, e) => Filter();

            RouteInit();
            SeedApps(); dcWant = Flag("discord", true); ShowApps(null);
            dcWant = Flag("discord", true); OptEnvProxy.IsChecked = Flag("envProxy", false); OptTun.IsChecked = Flag("tun", false); OptGames.IsChecked = Flag("games", true); OptAuto.IsChecked = Flag("auto", false); OptStart.IsChecked = StartupOn();
            OptAuto.Click += (s, e) => { S["auto"] = OptAuto.IsChecked == true; SaveSettings(); };
            OptTun.Click += (s, e) => SetTun(OptTun.IsChecked == true);
            F<Button>("SegProxy").Click += (s, e) => { if (Tun) { OptTun.IsChecked = false; SetTun(false); } };
            F<Button>("SegTun").Click += (s, e) => { if (!Tun) { OptTun.IsChecked = true; SetTun(true); } };
            TunPillUpd();
            F<Button>("UpdNowBtn").Click += (s, e) => UpdCheck(true);
            var ou = F<CheckBox>("OptUpd"); ou.IsChecked = Flag("autoupd", true); ou.Click += (s, e) => { S["autoupd"] = ou.IsChecked == true; SaveSettings(); if (ou.IsChecked == true) UpdCheck(); };
            OptTray.IsChecked = Flag("tray", true); OptTray.Click += (s, e) => { S["tray"] = OptTray.IsChecked == true; SaveSettings(); };
            var view = CollectionViewSource.GetDefaultView(Lines); view.GroupDescriptions.Add(new PropertyGroupDescription("Group"));
            Chart.SizeChanged += (s, e) => DrawChart();
            if (!shot) MakeTray();
            OptStart.Click += (s, e) => SetStartup(OptStart.IsChecked == true);
            if (!shot && OptStart.IsChecked == true) try { SetStartup(true); } catch { }   // путь и имя автозапуска — к текущему exe
            BindAdvanced();

            if (!shot) Recover();
            LoadLines();
            SetOff();
            var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) }; timer.Tick += (s, e) => Tick(); timer.Start();
            if (!shot) { var ut = new DispatcherTimer { Interval = TimeSpan.FromHours(6) }; ut.Tick += (s, e) => UpdCheck(); ut.Start(); var u0 = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) }; u0.Tick += (s, e) => { u0.Stop(); UpdCheck(); }; u0.Start(); }
            W.Loaded += (s, e) => W.Dispatcher.BeginInvoke(DispatcherPriority.ContextIdle, new Action(Started));
            if (!shot) RestoreWin();
            W.SizeChanged += (s, e) => { if ((W.ActualWidth < 465) != exitNarrow && exitFull != "") SetExit(exitFull); };
            if (Array.IndexOf(a, "--autostart") >= 0) { if (Flag("tray", true)) { W.ShowActivated = false; W.Loaded += (s, e) => W.Hide(); } else W.WindowState = WindowState.Minimized; }
            if (shot) { W.WindowStartupLocation = WindowStartupLocation.Manual; W.Left = -3000; W.Top = 0; W.ShowActivated = false; W.ShowInTaskbar = false; }
            if (look) { W.WindowStartupLocation = WindowStartupLocation.Manual; W.Left = 60; W.Top = 40; W.ShowActivated = true; W.ShowInTaskbar = false; W.Topmost = true; }
        }
        string XrayVer()
        {
            try { var v = FileVersionInfo.GetVersionInfo(P("xray.exe")).ProductVersion; if (!string.IsNullOrEmpty(v)) return v; } catch { }
            return "26.11.9";
        }

        async void Started()
        {
            if (shot) { await Shot(); return; }
            await Incy();
            if (St.Fresh && !shot) { Note("первый запуск: импорт подписок из INCY"); await ImportIncy(false); }
            RegScheme(); var dl = DeepUrl(Args); if (dl != null) DeepAdd(dl);
            if ((Flag("auto", false) || Array.IndexOf(Args, "--connect") >= 0) && !on && !busy && !incyNow && Lines.Count > 0) { Connect(); await Task.Delay(4000); }
            else if (!on) Check();
            if (Flag("substart", true)) await UpdateSubs(false, null); else PingAll();
        }

        // ---------- серверы ----------
        void LoadLines()
        {
            loading = true;
            try
            {
                var keep = Selected() != null ? Selected().Key : Str(S, "line");
                Lines.Clear();
                var order = St.Subs.Select(x => x.Id).ToList(); var hidden = new Dictionary<string, string>();
                foreach (var sv in St.Srvs.OrderBy(x => order.IndexOf(x.Sub) < 0 ? 999 : order.IndexOf(x.Sub)))
                {
                    var sub = St.Get(sv.Sub); bool ours = sub != null && OurSub(sub.Url);
                    string code; bool lk; var name = SplitName(sv.Name, out code, out lk);
                    name = Regex.Replace(name, "^Строго:\\s*", "");
                    var l = new Line { Name = name, Code = code, Key = sv.Key, Full = sv.Name, Host = sv.Host, Port = sv.Port, Lock = lk, Kind = sv.Kind ?? "", SubId = sv.Sub, GroupInfo = SubShort(sub), Ends = Store.Ends(sv, true) };
                    l.Udp = l.Kind.StartsWith("Hysteria");
                    l.FlagImage = Ui.Flag(code);
                    if (ours)
                    {
                        l.Hint = code == "A" ? "Самый быстрый · выход: Польша" : name.Contains("→") ? "Через Москву · выход: " + Country(code) : "Выход: " + Country(code);
                        l.Group = sub != null ? Brand(sub.Name) : "Niiiiii VPS";   // своя группа у каждой подписки, даже нашей
                        // 11.12 (владелец): строгие копии («🔒 Польша» рядом с «🇵🇱 Польша») не показываем — это то же, что режим «Весь трафик»
                        if (lk && St.Srvs.Any(y => y.Sub == sv.Sub && y.Key != sv.Key && SplitTwin(y.Name) == name)) { hidden[sv.Key] = St.Srvs.First(y => y.Sub == sv.Sub && y.Key != sv.Key && SplitTwin(y.Name) == name).Key; continue; }
                    }
                    else
                    {
                        l.Hint = (code.Length == 2 && Country(code) != code ? Country(code) + " · " : "") + l.Kind;
                        l.Group = sub != null ? Brand(sub.Name) : "Подписка";
                    }
                    Lines.Add(l);
                }
                // была выбрана скрытая строгая копия: берём обычную и режим «Весь трафик» — работает так же
                if (keep != null && hidden.ContainsKey(keep))
                {
                    Note("строгая копия скрыта: выбираю обычную, режим «Весь трафик»"); keep = hidden[keep];
                    if (RouteCur() != "all") { S["mode"] = "global"; CurFromMode("global"); SaveSettings(); F<RadioButton>("ModeGlobal").IsChecked = true; ShowModeHint(); if (on) ApplySoon(); }
                }
                var sel = Lines.FirstOrDefault(x => x.Key == keep) ?? Lines.FirstOrDefault(x => x.Full == keep) ?? Lines.FirstOrDefault();
                LinesList.SelectedItem = sel; Filter(); ShowLine(sel);
            }
            catch (Exception e) { Note("список серверов: " + e.Message); }
            finally { loading = false; }
        }
        // имя обычной (не строгой) строки без флага — для поиска пары к строгой копии; у строгих — null
        static string SplitTwin(string full) { string c; bool lk; var n = Regex.Replace(SplitName(full, out c, out lk), "^Строго:\\s*", ""); return lk ? null : n; }
        // «🇵🇱 Польша» → код PL; «🌐 Авто» → A; «🔒 …» — строгая линия
        static string SplitName(string full, out string code, out bool lk)
        {
            var sb = new StringBuilder(); var cc = new StringBuilder();
            for (int i = 0; i < full.Length; i++)
            {
                int cp = full[i];
                if (char.IsHighSurrogate(full[i]) && i + 1 < full.Length && char.IsLowSurrogate(full[i + 1])) { cp = char.ConvertToUtf32(full[i], full[i + 1]); i++; }
                if (cp >= 0x1F1E6 && cp <= 0x1F1FF) cc.Append((char)('A' + cp - 0x1F1E6)); else sb.Append(char.ConvertFromUtf32(cp));
            }
            var rest = sb.ToString().Trim(); code = cc.ToString(); if (code.Length > 2) code = code.Substring(0, 2);
            if (rest.StartsWith("🌐")) { if (code == "") code = "A"; rest = rest.Substring(2).Trim(); }
            lk = rest.StartsWith("🔒"); if (lk) rest = rest.Substring(2).Trim();
            if (code == "")
            {
                var m = new[] { new[] { "Польш", "PL" }, new[] { "Финлянд", "FI" }, new[] { "Нидерланд", "NL" }, new[] { "Москв", "RU" }, new[] { "Герман", "DE" }, new[] { "Швец", "SE" }, new[] { "Эстон", "EE" }, new[] { "Латв", "LV" }, new[] { "Литв", "LT" }, new[] { "США", "US" }, new[] { "Франц", "FR" } };
                foreach (var x in m) if (rest.Contains(x[0])) { code = x[1]; break; }
            }
            return rest == "" ? full : rest;
        }
        Line Selected() { return LinesList == null ? null : LinesList.SelectedItem as Line; }
        ListCollectionView qv;
        // 12.12 (владелец: «активный сервер остаётся снизу»): на главном выбранный сервер первым, его подписка — первой группой
        sealed class SelFirst : System.Collections.IComparer
        {
            readonly Func<Line> sel; readonly IList<Line> all;
            public SelFirst(Func<Line> sel, IList<Line> all) { this.sel = sel; this.all = all; }
            public int Compare(object a, object b)
            {
                Line x = (Line)a, y = (Line)b, s = sel();
                if (s != null)
                {
                    int gx = x.Group == s.Group ? 0 : 1, gy = y.Group == s.Group ? 0 : 1; if (gx != gy) return gx - gy;
                    int fx = x == s ? 0 : 1, fy = y == s ? 0 : 1; if (fx != fy) return fx - fy;
                }
                return all.IndexOf(x).CompareTo(all.IndexOf(y));
            }
        }
        // на главном — все серверы по подпискам, с прокруткой; выбранный держим в поле зрения
        void ShowLine(Line l)
        {
            bool was = loading; loading = true;
            try
            {
                if (qv != null && l != null && qv.Count > 0 && qv.GetItemAt(0) != l) qv.Refresh();   // 12.12: выбранный — первым
                QuickList.SelectedItem = l; if (l != null) QuickList.ScrollIntoView(l);
                QuickEmpty.Visibility = Lines.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
                QuickList.Visibility = Lines.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
            }
            finally { loading = was; }
        }
        // 13.12 (владелец: «размер окна можно увеличить и запоминать положение/размер после изменения»): «win» в settings.json —
        // левый край, верх, ширина, высота (обычного, не развёрнутого окна) и 1, если развёрнуто; пишется через 0,7 с после перемещения
        // или изменения размера. При запуске — только если окно хотя бы частью попадает на нынешние экраны (монитор могли отключить)
        // 13.12: в узком окне обрезается название страны, а «· N мс» остаётся видно всегда
        // окно уже 465: страну видно по флагу — остаются только миллисекунды
        string exitFull = ""; bool exitNarrow;
        void SetExit(string t)
        {
            exitFull = t; exitNarrow = W.ActualWidth > 0 && W.ActualWidth < 465;
            int k = t.LastIndexOf(" · "); bool ms = k > 0 && t.EndsWith(" мс");
            ExitText.Text = !ms ? t : exitNarrow ? "" : t.Substring(0, k); ExitMs.Text = !ms ? "" : exitNarrow ? t.Substring(k + 3) : t.Substring(k);
        }
        DispatcherTimer winT;
        void RestoreWin()
        {
            try
            {
                var a = Txt("win", "").Split(',');
                if (a.Length >= 5)
                {
                    var ci = System.Globalization.CultureInfo.InvariantCulture;
                    double l = double.Parse(a[0], ci), t = double.Parse(a[1], ci), w = Math.Max(W.MinWidth, double.Parse(a[2], ci)), h = Math.Max(W.MinHeight, double.Parse(a[3], ci));
                    double vl = SystemParameters.VirtualScreenLeft, vt = SystemParameters.VirtualScreenTop, vr = vl + SystemParameters.VirtualScreenWidth, vb = vt + SystemParameters.VirtualScreenHeight;
                    if (l + w - 80 > vl && l + 80 < vr && t + 20 > vt && t + 40 < vb)
                    {
                        W.WindowStartupLocation = WindowStartupLocation.Manual; W.Left = l; W.Top = t;
                        W.Width = Math.Min(w, vr - vl); W.Height = Math.Min(h, vb - vt);
                    }
                    if (a[4] == "1") W.WindowState = WindowState.Maximized;
                }
            }
            catch { }
            winT = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(700) }; winT.Tick += (s, e) => { winT.Stop(); SaveWin(); };
            W.LocationChanged += (s, e) => { winT.Stop(); winT.Start(); };
            W.SizeChanged += (s, e) => { winT.Stop(); winT.Start(); };
            W.StateChanged += (s, e) => { winT.Stop(); winT.Start(); };
        }
        void SaveWin()
        {
            if (!W.IsVisible || W.WindowState == WindowState.Minimized) return;
            bool mx = W.WindowState == WindowState.Maximized;
            var r = mx ? W.RestoreBounds : new Rect(W.Left, W.Top, W.ActualWidth, W.ActualHeight);
            if (r.IsEmpty || double.IsNaN(r.Left) || r.Width < 100) return;
            var ci = System.Globalization.CultureInfo.InvariantCulture;
            var v = string.Join(",", new[] { r.Left, r.Top, r.Width, r.Height }.Select(x => Math.Round(x).ToString(ci))) + "," + (mx ? "1" : "0");
            if (Txt("win", "") != v) { S["win"] = v; SaveSettings(); }
        }
        void MaxToggle() { W.WindowState = W.WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized; }
        // плавная прокрутка колёсиком: ближайший к курсору список или страница, который ещё может прокрутиться в эту сторону
        readonly Dictionary<ScrollViewer, double[]> glide = new Dictionary<ScrollViewer, double[]>(); TimeSpan glideT;
        void Wheel(object s, MouseWheelEventArgs e)
        {
            for (var d = e.OriginalSource as DependencyObject; d != null; d = d is Visual ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d))
            {
                var sv = d as ScrollViewer; if (sv == null || sv.ScrollableHeight <= 0) continue;
                double[] g; if (!glide.TryGetValue(sv, out g)) g = new[] { sv.VerticalOffset, sv.VerticalOffset };
                if (e.Delta > 0 ? g[1] <= 0 : g[1] >= sv.ScrollableHeight) continue;
                g[1] = Math.Max(0, Math.Min(sv.ScrollableHeight, g[1] - e.Delta * 0.9));
                if (glide.Count == 0) { glideT = TimeSpan.Zero; CompositionTarget.Rendering += Glide; }
                glide[sv] = g; e.Handled = true; return;
            }
        }
        void Glide(object s, EventArgs e)
        {
            var t = ((RenderingEventArgs)e).RenderingTime; double dt = glideT == TimeSpan.Zero ? 0.016 : Math.Min(0.05, (t - glideT).TotalSeconds); if (t == glideT) return; glideT = t;
            double k = 1 - Math.Pow(0.0005, dt / 0.32);
            foreach (var kv in glide.ToList())
            {
                var g = kv.Value; g[0] += (g[1] - g[0]) * k;
                if (Math.Abs(g[1] - g[0]) < 0.5) { g[0] = g[1]; glide.Remove(kv.Key); }
                kv.Key.ScrollToVerticalOffset(g[0]);
            }
            if (glide.Count == 0) CompositionTarget.Rendering -= Glide;
        }
        void Filter()
        {
            var q = SearchBox.Text.Trim().ToLowerInvariant();
            var view = CollectionViewSource.GetDefaultView(Lines);
            view.Filter = q == "" ? (Predicate<object>)null : o => { var x = (Line)o; return (x.Name + " " + x.Hint + " " + x.Group + " " + x.Kind).ToLowerInvariant().Contains(q); };
            bool none = Lines.Count == 0 || (q != "" && !Lines.Any(x => view.Filter(x)));
            LinesEmpty.Text = Lines.Count == 0 ? "Серверов пока нет. Добавьте подписку кнопкой «+» на главном экране." : "Ничего не найдено.";
            LinesEmpty.Visibility = none ? Visibility.Visible : Visibility.Collapsed;
        }
        async void LineChanged()
        {
            var l = Selected(); ShowLine(l);
            if (loading || l == null) return;
            S["line"] = l.Key; SaveSettings(); ShowModeHint();
            if (on && !busy) await Restart();
        }

        // ---------- подписки ----------
        async Task UpdateSubs(bool user, string only)
        {
            if (updating) return; updating = true; ReloadBtn.IsEnabled = UpdAllBtn.IsEnabled = false;
            var list = St.Subs.Where(x => x.Id != Store.Manual && (only == null || x.Id == only || only == "*due" && Due(x) || only == "*fresh" && Fresh(x))).ToList();     // 12.12: *fresh — при подключении
            if (list.Count == 0) { updating = false; ReloadBtn.IsEnabled = UpdAllBtn.IsEnabled = true; return; }
            string ua = Str(S, "ua"), how = Txt("hwid", "incy"); bool ins = Flag("insecure", false);
            IWebProxy px = on ? new WebProxy("127.0.0.1", curHttp) : null;
            foreach (var x in list) { var v = SubViews.FirstOrDefault(y => y.Id == x.Id); if (v != null) v.Busy(); }
            var cur = Selected() != null ? St.Srvs.FirstOrDefault(x => x.Key == Selected().Key) : null; string before = cur != null ? cur.Json + cur.Link : null; var rt = Route();
            var res = await Task.Run(() =>
            {
                var r = new List<string>(); string hw = null;
                try { hw = St.Hwid(how); } catch { }
                foreach (var x in list) { var e = St.Update(x, ua, hw, ins, px); r.Add(x.Name + ": " + (e == null ? "серверов " + x.Count : e)); }
                // 1.2.0: базы того профиля, по которому идут правила (как cur_prof эталона), раз в routing-geo-update-interval или 72 ч
                try { bool got; var e = St.FetchGeo(St.CurProf(cur, rt), px, false, out got); if (e != null) r.Add("базы списков: " + e); else if (got) r.Add("базы списков обновлены"); } catch { }
                try { St.Save(); } catch (Exception e) { r.Add("не сохранить: " + e.Message); }
                return r;
            });
            foreach (var r in res) Note("подписка " + r);
            updating = false; ReloadBtn.IsEnabled = UpdAllBtn.IsEnabled = true;
            LoadLines(); ShowSubs(); ShowModeHint(); PingAll();
            var now = Selected() != null ? St.Srvs.FirstOrDefault(x => x.Key == Selected().Key) : null;
            if (on && before != null && (now == null || now.Json + now.Link != before)) { Note("сервер в подписке изменился — переподключаю"); ApplyQuiet(); }
        }
        async Task ImportIncy(bool user)
        {
            if (!IncyImportable()) { Note("импорт из INCY недоступен"); return; }
            ImportBtn.IsEnabled = false;
            string r = await Task.Run(() => Run(Py, "-X utf8 -I \"" + P("incy-import.py") + "\"", 30000));
            ImportBtn.IsEnabled = true;
            int n = 0;
            try
            {
                var last = (r ?? "").Trim().Split('\n').Last().Trim();
                foreach (Dictionary<string, object> d in J.Deserialize<object[]>(last))
                {
                    var u = Str(d, "url"); if (!u.StartsWith("http") || St.Subs.Any(x => x.Url == u)) continue;
                    var sb = St.AddSub(u); if (Str(d, "name") != "") sb.Name = Str(d, "name"); n++;
                }
                St.Save();
            }
            catch { Note("INCY: подписки не прочитать"); }
            Note("из INCY добавлено подписок: " + n); ShowSubs();
            if (user) Toast2(n == 0 ? "Новых подписок в INCY нет" : "Добавлено подписок: " + n);
            await UpdateSubs(user, null);
        }
        // 11.12: ссылка «Подключить» из кабинета — niiiiii://add/<ссылка подписки>. Сами не добавляем: показываем ссылку,
        // человек нажимает «Добавить» (чужой сайт не подсунет подписку молча)
        public static string DeepUrl(string[] a)
        {
            foreach (var x in a ?? new string[0])
            {
                var m = Regex.Match(x ?? "", @"^niiiiii:(?://)?(?:add/)?(.+)$", RegexOptions.IgnoreCase); if (!m.Success) continue;
                var u = m.Groups[1].Value.Trim(); if (Regex.IsMatch(u, "^https?%3A", RegexOptions.IgnoreCase)) u = Uri.UnescapeDataString(u);
                if (Regex.IsMatch(u, @"^https?://\S+$", RegexOptions.IgnoreCase) && u.Length < 2000) return u;
            }
            return null;
        }
        void DeepAdd(string u)
        {
            ShowWin(); Note("ссылка из браузера: " + (Uri.IsWellFormedUriString(u, UriKind.Absolute) ? new Uri(u).Host : "?"));
            if (St.Subs.Any(x => x.Url == u)) { Toast2("Эта подписка уже добавлена"); return; }
            AddBox.Text = u; OpenSheet(null);
            AddHint.Text = "Ссылка пришла из браузера (" + new Uri(u).Host + "). Нажмите «Добавить», если это ваша подписка."; AddHint.Foreground = Ui.Mut;
        }
        // своя схема ссылок в реестре пользователя: путь к программе может меняться, поэтому пишем при каждом запуске
        static void RegScheme()
        {
            try
            {
                using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Classes\niiiiii"))
                {
                    k.SetValue("", "URL:Niiiiii Connect"); k.SetValue("URL Protocol", "");
                    using (var i = k.CreateSubKey("DefaultIcon")) i.SetValue("", "\"" + Exe + "\",0");
                    using (var c = k.CreateSubKey(@"shell\open\command")) c.SetValue("", "\"" + Exe + "\" \"%1\"");
                }
            }
            catch { }
        }
        async void Add()
        {
            var t = AddBox.Text.Trim(); AddHint.Foreground = Ui.Mut;
            if (t == "") { AddHint.Text = "Вставьте ссылку подписки или серверов."; AddHint.Foreground = Ui.Bad; return; }
            if (Store.IsLink(t))
            {
                int n = St.AddLinks(t); St.Save(); Note("добавлено серверов: " + n);
                if (n == 0) { AddHint.Text = "Ссылку не удалось разобрать. Проверьте, что она скопирована целиком."; AddHint.Foreground = Ui.Bad; return; }
                AddBox.Text = ""; LoadLines(); ShowSubs(); PingAll(); CloseSheet(); Toast2("Добавлено серверов: " + n); return;
            }
            if (!Regex.IsMatch(t, "^https?://\\S+$", RegexOptions.IgnoreCase)) { AddHint.Text = "Нужна ссылка вида https://… или vless://, vmess://, trojan://, ss://, hysteria2://"; AddHint.Foreground = Ui.Bad; return; }
            if (St.Subs.Any(x => x.Url == t)) { AddHint.Text = "Эта подписка уже добавлена."; AddHint.Foreground = Ui.Bad; return; }
            var sb = St.AddSub(t); St.Save(); ShowSubs(); AddHint.Text = "Загрузка подписки…"; AddBtn.IsEnabled = false;
            await UpdateSubs(true, sb.Id); AddBtn.IsEnabled = true;
            if (string.IsNullOrEmpty(sb.Error)) { AddBox.Text = ""; CloseSheet(); Toast2("«" + sb.Name + "»: " + Servers(sb.Count)); }
            else { AddHint.Text = "Подписка сохранена, но не загрузилась: " + sb.Error; AddHint.Foreground = Ui.Bad; }
        }
        bool IncyImportable()
        {
            return System.IO.File.Exists(Py) && System.IO.File.Exists(P("incy-import.py"))
                && System.IO.File.Exists(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"incy\incy.db"));
        }
        // пора обновлять: прошло время из настроек (или из заголовка подписки, иначе 12 ч) с последней попытки, удачной или нет
        bool Fresh(Sub x) { return Store.Now() - Math.Max(x.Updated, x.Tried) > 600000L; }
        bool Due(Sub x)
        {
            int every = Int("subHours", 0); long h = every > 0 ? every : x.Hours > 0 ? x.Hours : 12;
            return Store.Now() - Math.Max(x.Updated, x.Tried) > 3600000L * h;
        }
        // 11.12: тариф на главном экране. Данные — заголовок subscription-userinfo (expire — 00:00 дня после оплаченного;
        // total 0 — без лимита), кнопка ведёт на profile-web-page-url, иначе support-url. Бесплатный доступ заголовка не шлёт — плашки нет
        string planUrl;
        static string Gb(long u, long t)        // «345 из 400 ГБ»: тарифы в целых гигабайтах, дробь — только меньше 10
        {
            Func<long, string> g = v => { double d = v / 1073741824.0;     // 13.12 (владелец: «Да, вариант 1»): ГБ = 1024³ байт, как у сервера и сторонних приложений
                return d < 10 ? d.ToString("0.#", new System.Globalization.CultureInfo("ru-RU")) : Math.Round(d).ToString(); };
            return g(u) + " из " + g(t) + " ГБ";
        }
        // 1.3.4: кабинет поставщика с главного экрана: Telegram без сервера может не открыться, а сайт поставщика идёт напрямую (Routing.Near).
        // own — только подписка выбранного сервера, иначе и первая, где ссылка есть
        string CabUrl(bool own)
        {
            Func<Sub, bool> ok = x => x != null && Regex.IsMatch(x.Web ?? "", "^https://"); var l = Selected(); var a = l == null ? null : St.Get(l.SubId);
            if (!ok(a)) a = own ? null : St.Subs.FirstOrDefault(ok);
            return a == null ? "" : a.Web;
        }
        bool dead;      // последняя проверка через включённый сервер не прошла
        void ShowCab(string demo = null)
        {
            F<Button>("CabBtn").Visibility = demo != null || CabUrl(false) != "" ? Visibility.Visible : Visibility.Collapsed;
            var t = demo ?? ""; var l = Selected();
            if (demo == null && !shot && l != null && !busy && CabUrl(true) != "")
            {
                if (on ? dead : l.Ping == "нет связи" && !l.Udp) t = "Сервер не отвечает";
                else if (!on && !string.IsNullOrEmpty(St.Get(l.SubId).Error)) t = "Подписка не обновилась";
            }
            F<TextBlock>("CabHintText").Text = t; F<StackPanel>("CabHint").Visibility = t != "" ? Visibility.Visible : Visibility.Collapsed;
            PowerFit(IncyBanner.Visibility == Visibility.Visible);
        }
        // кнопка питания меньше: виден баннер INCY или подсказка в низком (запомненном) окне — чтобы список серверов не сжимался в полоску
        double powerK = 1;
        void PowerFit(bool incy)
        {
            double k = incy ? .8 : F<StackPanel>("CabHint").Visibility == Visibility.Visible && W.ActualHeight < 580 ? .7 : 1;
            if (k != powerK) { powerK = k; PowerBtn.LayoutTransform = k == 1 ? Transform.Identity : new ScaleTransform(k, k); }
        }
        void ShowPlan(Sub demo = null)
        {
            if (!shot) ShowCab();
            Sub x = demo; var l = Selected();
            if (x == null && l != null) { var sv = St.Srvs.FirstOrDefault(y => y.Key == l.Key); if (sv != null) x = St.Get(sv.Sub); }
            Func<Sub, bool> has = y => y.Expire > 0 || y.Total > 0 || !string.IsNullOrWhiteSpace(y.Announce);   // 12.12: и уведомление кабинета
            if (x != null && !has(x)) x = null;     // 12.12 (владелец: «выбрана моя ссылка и показывает тариф» — чужой, test): только тариф выбранной подписки; тарифы всех — в «Все серверы»
            if (x == null && l == null) x = St.Subs.FirstOrDefault(has);
            var b = F<Border>("PlanBanner");
            if (x == null) { b.Visibility = Visibility.Collapsed; return; }
            var ru = new System.Globalization.CultureInfo("ru-RU"); var parts = new List<string>(); int lvl = 0; string act = "Тариф";
            if (x.Expire > 0)
            {
                var d = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(x.Expire).ToLocalTime(); var left = d - DateTime.Now; var last = d.AddSeconds(-1).ToString("d MMMM", ru);
                if (left.TotalSeconds <= 0) { parts.Add("Срок закончился " + last); lvl = 2; act = "Продлить"; }
                else
                {
                    int n = (int)Math.Ceiling(left.TotalDays); int m = n % 100, k = n % 10;
                    parts.Add("До " + last + (n <= 7 ? " · " + (k == 1 && m != 11 ? "остался " + n + " день" : "осталось " + n + (k >= 2 && k <= 4 && (m < 12 || m > 14) ? " дня" : " дней")) : ""));
                    if (left.TotalDays <= 1) { lvl = 1; act = "Продлить"; }
                }
            }
            var bar = F<Grid>("PlanBar");
            if (x.Total > 0)
            {
                long u = x.Up + x.Down; double f = Math.Min(1.0, u / (double)x.Total);
                if (u >= x.Total) { parts.Add("трафик закончился: " + Gb(u, x.Total)); lvl = 2; if (act == "Тариф") act = "Докупить"; }
                else { parts.Add("трафик " + Gb(u, x.Total)); if (f >= .8) { lvl = Math.Max(lvl, 1); if (act == "Тариф") act = "Докупить"; } }
                F<ColumnDefinition>("PlanUsed").Width = new GridLength(Math.Max(f, .002), GridUnitType.Star); F<ColumnDefinition>("PlanFree").Width = new GridLength(Math.Max(1 - f, .002), GridUnitType.Star);
                F<Border>("PlanFill").Background = lvl == 2 ? Ui.Bad : lvl == 1 ? (Brush)Ui.Br("#E8A33D") : (Brush)W.FindResource("Grad");
                bar.Visibility = Visibility.Visible;
            }
            else bar.Visibility = Visibility.Collapsed;
            var an = (x.Announce ?? "").Trim(); if (an.Length > 300) an = an.Substring(0, 297) + "…";
            if (parts.Count == 0 && an == "") { b.Visibility = Visibility.Collapsed; return; }
            var txt = string.Join(" · ", parts); if (txt != "") txt = char.ToUpper(txt[0]) + txt.Substring(1);
            F<TextBlock>("PlanText").Text = an != "" ? an : txt;   // 12.12: текст уведомления первым, тариф строкой ниже
            var ps = F<TextBlock>("PlanSub"); ps.Text = an != "" ? txt : ""; ps.Visibility = ps.Text != "" ? Visibility.Visible : Visibility.Collapsed;
            b.Background = lvl == 0 ? Ui.Key("Gl") : Ui.Br(lvl == 2 ? "#2EEF5B5B" : "#24E8A33D"); b.BorderBrush = lvl == 0 ? Ui.Key("Pline") : Ui.Br(lvl == 2 ? "#66EF5B5B" : "#66E8A33D");
            planUrl = Regex.IsMatch(x.Web ?? "", "^https://") ? x.Web : Regex.IsMatch(x.Support ?? "", "^https://") ? x.Support : null;
            var pb = F<Button>("PlanBtn"); pb.Content = act; pb.Visibility = planUrl != null ? Visibility.Visible : Visibility.Collapsed;
            b.Visibility = Visibility.Visible;
            // напоминание в трее раз в день на уровень: окно часто свёрнуто
            var key = x.Id + "|" + lvl + "|" + DateTime.Now.ToString("yyyyMMdd");
            if (lvl > 0 && txt != "" && !shot && demo == null && Tray != null && Str(S, "planWarn") != key)
            {
                S["planWarn"] = key; SaveSettings();
                Tray.ShowBalloonTip(8000, lvl == 2 ? "Подписка закончилась" : "Подписка скоро закончится", txt, lvl == 2 ? WF.ToolTipIcon.Warning : WF.ToolTipIcon.Info);
            }
        }
        void ShowSubs()
        {
            SubViews.Clear(); F<TextBlock>("SubsEmpty").Visibility = St.Subs.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            foreach (var x in St.Subs)
            {
                var v = new SubView { Id = x.Id, Name = Brand(x.Name ?? "Подписка") };
                int n = St.Srvs.Count(y => y.Sub == x.Id);
                if (St.Subs.Count(y => y.Name == x.Name) > 1)       // одинаковые названия: подсказать по первым серверам
                    v.Name = Brand(x.Name) + " · " + string.Join(", ", St.Srvs.Where(y => y.Sub == x.Id).Take(2).Select(y => { string c0; bool l0; return Regex.Replace(SplitName(y.Name, out c0, out l0), "^Строго:\\s*", ""); }));
                v.Info = Servers(n) + (x.Id == Store.Manual ? " · добавлены вручную" : " · " + (x.Updated > 0 ? "обновлена " + Ago(x.Updated) : "ещё не загружена"));
                var parts = new List<string>();
                if (x.Total > 0)
                {
                    double f = Math.Min(1.0, (x.Up + x.Down) / (double)x.Total);
                    parts.Add("трафик " + Size(x.Up + x.Down) + " из " + Size(x.Total));
                    v.BarVis = Visibility.Visible; v.UsedW = new GridLength(Math.Max(f, .002), GridUnitType.Star); v.FreeW = new GridLength(Math.Max(1 - f, .002), GridUnitType.Star);
                }
                else if (x.Up + x.Down > 0) parts.Add("трафик " + Size(x.Up + x.Down));
                if (x.Expire > 0)
                {
                    var d = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(x.Expire).ToLocalTime(); int days = (int)Math.Ceiling((d - DateTime.Now).TotalDays);
                    parts.Add(days < 0 ? "срок закончился " + d.ToString("dd.MM.yyyy") : "до " + d.ToString("dd.MM.yyyy") + (days <= 5 ? " — осталось " + days + " дн." : ""));
                }
                if (!string.IsNullOrEmpty(x.Error)) { v.Info2 = "Не обновилась: " + x.Error + "."; v.Info2Brush = Ui.Bad; }
                else
                {
                    var an = (x.Announce ?? "").Trim(); if (an.Length > 160) an = an.Substring(0, 157) + "…";
                    v.Info2 = string.Join(" · ", parts) + (an != "" ? (parts.Count > 0 ? "\n" : "") + an : ""); v.Info2Brush = Ui.Mut;
                }
                v.Info2Vis = v.Info2 != "" ? Visibility.Visible : Visibility.Collapsed;
                v.WebVis = Regex.IsMatch(x.Web ?? "", "^https?://") ? Visibility.Visible : Visibility.Collapsed;
                v.UpdVis = x.Id == Store.Manual ? Visibility.Collapsed : Visibility.Visible;
                SubViews.Add(v);
            }
            ShowPlan();
        }
        // подписка Niiiiii VPS: домен сравниваем по отпечатку, чтобы в открытом коде не было адреса серверов
        static bool OurSub(string url)
        {
            try
            {
                var h = new Uri(url).Host.ToLowerInvariant().Split('.'); if (h.Length < 2) return false;
                using (var s = SHA256.Create())
                    return BitConverter.ToString(s.ComputeHash(Encoding.ASCII.GetBytes(h[h.Length - 2] + "." + h[h.Length - 1]))).Replace("-", "").ToLowerInvariant().StartsWith("3fe80bf3d96f5372");
            }
            catch { return false; }
        }
        static string SubShort(Sub x)
        {
            if (x == null) return ""; if (x.Id == Store.Manual) return "свои серверы";
            if (!string.IsNullOrEmpty(x.Error)) return "не обновилась";
            var ru = new System.Globalization.CultureInfo("ru-RU"); var p = new List<string>();
            if (x.Expire > 0) { var d = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(x.Expire).ToLocalTime(); p.Add(d <= DateTime.Now ? "срок закончился" : "до " + d.AddSeconds(-1).ToString("d MMMM", ru)); }
            if (x.Total > 0) p.Add(((x.Up + x.Down) / 1073741824.0).ToString("0.#", ru) + " из " + (x.Total / 1073741824.0).ToString("0.#", ru) + " ГБ");
            if (p.Count == 0 && x.Updated > 0) p.Add("обновлена " + Ago(x.Updated));
            return string.Join(" · ", p);
        }
        static string Brand(string n) { return Regex.Replace(n ?? "", "^niiiiii", "Niiiiii"); }
        static string Servers(int n) { int m = n % 100, k = n % 10; return n + (m >= 11 && m <= 14 ? " серверов" : k == 1 ? " сервер" : k >= 2 && k <= 4 ? " сервера" : " серверов"); }
        static string Ago(long ms)
        {
            var t = DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMilliseconds(ms);
            return t.TotalMinutes < 1 ? "только что" : t.TotalHours < 1 ? (int)t.TotalMinutes + " мин назад" : t.TotalDays < 1 ? (int)t.TotalHours + " ч назад" : (int)t.TotalDays + " дн. назад";
        }
        void SubClick(object sender, RoutedEventArgs e)
        {
            var b = e.OriginalSource as Button; if (b == null) return;
            var id = b.Tag as string; var v = SubViews.FirstOrDefault(x => x.Id == id); var sub = St.Get(id); if (sub == null || v == null) return;
            switch (b.Uid)
            {
                case "upd": UpdateSubs(true, id); break;
                case "web": try { if (Regex.IsMatch(sub.Web ?? "", "^https?://")) Process.Start(sub.Web); } catch { } break;
                case "del": foreach (var x in SubViews) x.Confirm = false; v.Confirm = true; break;
                case "no": v.Confirm = false; break;
                case "yes":
                    bool cur = Selected() != null && Selected().SubId == id;
                    St.Remove(id); St.Save(); Note("подписка удалена: " + sub.Name); LoadLines(); ShowSubs(); ShowModeHint();
                    if (cur && on) { if (Selected() == null) Disconnect(); else ApplySoon(); }
                    break;
            }
        }

        // ---------- списки и режим ----------
        void ShowList()
        {
            loading = true;
            listShown = ListDirect.IsChecked == true ? "direct" : ListBlock.IsChecked == true ? "block" : "proxy";
            var l = listShown == "direct" ? St.L.Direct : listShown == "block" ? St.L.Block : St.L.Proxy;
            F<TextBlock>("ListAbout").Text = listShown == "direct" ? "Эти сайты всегда идут напрямую, в любом режиме. Например, банк или сайт, который не пускает из-за границы." : listShown == "block" ? "Эти адреса не откроются совсем. Например, реклама." : "Эти сайты всегда идут через сервер, в любом режиме.";     // 12.12
            ListText.Text = string.Join("\r\n", l); loading = false; ListHint.Text = Counts();
        }
        string Counts() { return "Через сервер: " + St.L.Proxy.Count + " · напрямую: " + St.L.Direct.Count + " · блокировать: " + St.L.Block.Count; }
        void SaveList()
        {
            var items = ListText.Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).Where(x => x != "").Distinct().ToList();
            if (listShown == "direct") St.L.Direct = items; else if (listShown == "block") St.L.Block = items; else St.L.Proxy = items;
            St.Save(); loading = true; ListText.Text = string.Join("\r\n", items); loading = false;
            ListHint.Text = "Сохранено. " + Counts(); Note("списки сохранены: " + Counts());
            ApplySoon();
        }
        void ShowModeHint()
        {
            var m = Txt("mode", "sub"); var l = Selected(); var rc = RouteCur(); var sv = l != null ? St.Srvs.FirstOrDefault(x => x.Key == l.Key) : null;
            var pr = sv != null ? St.Profile(sv) : null;
            string t;
            if (m == "global") t = "Всё через сервер, кроме домашней сети. Выбирайте, если сайт не открывается в других режимах. Российские сайты тоже пойдут через сервер, и некоторые банки могут не пустить.";     // 12.12: владелец — «по маршрутам непонятно»
            else if (m == "split")
                t = pr != null ? "Через сервер — только сайты и сервисы, заблокированные в России. Всё остальное, и зарубежное тоже, — напрямую. Если нужный сайт не открывается, впишите его ниже в список «Через сервер»."
                               : "В подписке нет списка блокировок, поэтому действуют её правила.";
            else t = sv != null && sv.Json != null ? "Рекомендуем. Российские сайты, банки и игры идут напрямую, остальное — через сервер. Списки задаёт подписка и обновляет сама." : "У этого сервера нет правил подписки, поэтому — как «Заблокированное», если в подписке есть список блокировок.";
            var my = Routing.Builtin(rc) ? null : MyProfile(rc);      // 1.2.0: свой профиль (например, «Мои настройки» из прежних «Расширенных»)
            if (my != null) t = "Свой профиль «" + Routing.Str(my, "Name", rc) + "»: свои списки, DNS и порядок правил.";
            ModeHint.Text = t;
            ChipModeText.Text = my != null ? Routing.Str(my, "Name", rc) : m == "global" ? "Весь трафик" : m == "split" ? "Только заблокированное" : "По подписке";
            DrawRoutes();
        }

        // пинг серверов: адрес сервера узнаём один раз (кэш), затем две попытки и берём лучшую — первая с холодным DNS и путём давала 600 мс;
        // в TUN проверка идёт мимо адаптера ядра, через настоящий адаптер, иначе ICMP не проходит, а TCP «соединяется» сразу с самим ядром
        bool pinging;
        void PingAll() { PingAll(false); }
        async void PingAll(bool quiet)
        {
            if (pinging) return; pinging = true;
            try
            {
                var src = on && curTun ? await Task.Run(() => Phys()) : null; var memo = new System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<int>>();
                await Task.WhenAll(Lines.ToList().Select(async line =>
                {
                    if (quiet && line.RealAt > DateTime.Now.AddMinutes(-10)) return;
                    if (!quiet || string.IsNullOrEmpty(line.Ping)) { line.Ping = "…"; line.PingBrush = Ui.Mut; }
                    int ms = await Task.Run(() => LinePing(line, src, memo));
                    line.Ping = ms < 0 ? "нет связи" : ms + " мс"; line.PingBrush = ms < 0 ? Ui.Bad : ms < 80 ? Ui.Good : ms < 200 ? Ui.Warn : Ui.Bad;
                }));
                // без ответа — ещё раз через 3 с: сразу после запуска Windows сеть и DNS бывают ещё не готовы
                var miss = Lines.Where(l => l.Ping == "нет связи").ToList();
                if (miss.Count > 0)
                {
                    await Task.Delay(3000); memo = new System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<int>>();
                    await Task.WhenAll(miss.Select(async line =>
                    {
                        int ms = await Task.Run(() => LinePing(line, src, memo));
                        if (ms >= 0) { line.Ping = ms + " мс"; line.PingBrush = ms < 80 ? Ui.Good : ms < 200 ? Ui.Warn : Ui.Bad; }
                    }));
                }
                if (!quiet) ShowLine(Selected());
            }
            finally { pinging = false; }
        }
        static readonly Dictionary<string, IPAddress> dnsCache = new Dictionary<string, IPAddress>();
        static IPAddress Resolve(string host)
        {
            IPAddress ip; if (IPAddress.TryParse(host, out ip)) return ip;
            lock (dnsCache) if (dnsCache.TryGetValue(host, out ip)) return ip;
            try
            {
                var t = Dns.GetHostAddressesAsync(host); if (!t.Wait(4000)) return null;
                ip = t.Result.FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork) ?? t.Result.FirstOrDefault();
            }
            catch { return null; }
            if (ip != null) lock (dnsCache) dnsCache[host] = ip;
            return ip;
        }
        class Src { public IPAddress Ip; public int Index; public string Name; }

        // 13.12 (владелец выбрал из списка улучшений «Реальная задержка»): кнопка пинга меряет, за сколько через сервер
        // открывается проверочная страница (gstatic generate_204), как «реальная задержка» в Happ и v2RayTun. На каждый сервер —
        // временное ядро: конфиг как у подключения в режиме «Весь трафик», вход — только HTTP-прокси с паролем на 127.0.0.1;
        // в режиме TUN исходящие привязаны к настоящему адаптеру. Свои процессы — по PID, основное ядро не трогаем
        bool delaying;
        async void RealDelayAll()
        {
            if (delaying || pinging) return; delaying = true;
            try
            {
                var src = on && curTun ? await Task.Run(() => Phys()) : null;
                var ls = Lines.ToList(); foreach (var l in ls) { l.Ping = "…"; l.PingBrush = Ui.Mut; }
                var gate = new SemaphoreSlim(4); var o = MakeOpt();
                await Task.WhenAll(ls.Select(async l =>
                {
                    await gate.WaitAsync();
                    try
                    {
                        var sv = St.Srvs.FirstOrDefault(x => x.Key == l.Key);
                        int ms = sv == null ? -1 : await Task.Run(() => RealDelay(sv, o, src));
                        if (ms < 0) { int tcp = await Task.Run(() => LinePing(l, src, new System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<int>>())); l.Ping = tcp < 0 ? "нет связи" : "вход " + tcp + " мс"; l.PingBrush = Ui.Bad; }
                        else { l.Ping = ms + " мс"; l.PingBrush = ms < 700 ? Ui.Good : ms < 1500 ? Ui.Warn : Ui.Bad; }
                        l.RealAt = DateTime.Now;
                    }
                    finally { gate.Release(); }
                }));
                ShowLine(Selected());
            }
            finally { delaying = false; }
        }
        int RealDelay(Srv sv, Opt o0, Src src)
        {
            string tmp = null; Process px = null;
            try
            {
                var o = Store.Clone(o0, "global"); o.Log = "none"; o.LogFile = ""; o.Lan = false; string geo;
                var c = St.Build(sv, o, out geo);
                int port; var l0 = new TcpListener(IPAddress.Loopback, 0); l0.Start(); port = ((IPEndPoint)l0.LocalEndpoint).Port; l0.Stop();
                string user = Guid.NewGuid().ToString("N").Substring(0, 12), pass = Guid.NewGuid().ToString("N");
                c["inbounds"] = new List<object> { new Dictionary<string, object> { { "tag", "rd-in" }, { "protocol", "http" }, { "listen", "127.0.0.1" }, { "port", port },
                    { "settings", new Dictionary<string, object> { { "accounts", new List<object> { new Dictionary<string, object> { { "user", user }, { "pass", pass } } } } } } } };
                c.Remove("api"); c.Remove("stats"); c.Remove("policy");
                var rt = c.ContainsKey("routing") ? c["routing"] as Dictionary<string, object> : null;
                if (rt != null && rt.ContainsKey("rules"))
                    rt["rules"] = ((System.Collections.IEnumerable)rt["rules"]).Cast<object>().Where(r => { var d = r as Dictionary<string, object>; return d == null || !d.ContainsKey("inboundTag"); }).ToList();
                if (src != null && src.Name != null)
                    foreach (var ob in ((System.Collections.IEnumerable)c["outbounds"]).Cast<object>().OfType<Dictionary<string, object>>())
                    {
                        var pr = ob.ContainsKey("protocol") ? ob["protocol"] as string : "";
                        if (pr == "blackhole" || pr == "dns") continue;
                        var ss = ob.ContainsKey("streamSettings") ? ob["streamSettings"] as Dictionary<string, object> : null; if (ss == null) { ss = new Dictionary<string, object>(); ob["streamSettings"] = ss; }
                        var so = ss.ContainsKey("sockopt") ? ss["sockopt"] as Dictionary<string, object> : null; if (so == null) { so = new Dictionary<string, object>(); ss["sockopt"] = so; }
                        if (!so.ContainsKey("dialerProxy")) so["interface"] = src.Name;
                    }
                tmp = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "nc-rd-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".json");
                System.IO.File.WriteAllText(tmp, Store.Json(c), new UTF8Encoding(false));
                var psi = new ProcessStartInfo(P("xray.exe"), "run -config \"" + tmp + "\"") { WorkingDirectory = Dir, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                psi.EnvironmentVariables["XRAY_LOCATION_ASSET"] = geo;
                px = Process.Start(psi); px.OutputDataReceived += (s, e) => { }; px.ErrorDataReceived += (s, e) => { }; px.BeginOutputReadLine(); px.BeginErrorReadLine();
                bool up = false; for (int i = 0; i < 30 && !px.HasExited; i++) { if (TcpPing(IPAddress.Loopback, port, null) >= 0) { up = true; break; } Thread.Sleep(150); }
                if (!up) return -1;
                int best = -1;
                for (int i = 0; i < 2; i++)
                {
                    try
                    {
                        var q = (HttpWebRequest)WebRequest.Create("https://www.gstatic.com/generate_204");
                        q.Proxy = new WebProxy("127.0.0.1", port) { Credentials = new NetworkCredential(user, pass) }; q.KeepAlive = false; q.Timeout = 6000; q.ReadWriteTimeout = 6000; q.AllowAutoRedirect = false;
                        var sw = Stopwatch.StartNew();
                        using (var r = (HttpWebResponse)q.GetResponse()) { if ((int)r.StatusCode == 204 || (int)r.StatusCode == 200) { int ms = (int)sw.ElapsedMilliseconds; if (best < 0 || ms < best) best = ms; } }
                    }
                    catch { }
                }
                return best;
            }
            catch { return -1; }
            finally
            {
                try { if (px != null && !px.HasExited) { px.Kill(); px.WaitForExit(2000); } } catch { }
                try { if (tmp != null) System.IO.File.Delete(tmp); } catch { }
            }
        }
        // настоящий адаптер: включён, есть шлюз IPv4, не наш TUN
        static Src Phys()
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                if (ni.Name == "Niiiiii" || ni.Description.IndexOf("Wintun", StringComparison.OrdinalIgnoreCase) >= 0 || ni.Description.IndexOf("Niiiiii", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                var p = ni.GetIPProperties();
                if (!p.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any))) continue;
                var a = p.UnicastAddresses.FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);
                if (a != null) { try { return new Src { Ip = a.Address, Index = p.GetIPv4Properties().Index, Name = ni.Name }; } catch { } }
            }
            return null;
        }
        static int LinePing(Line l, Src src, System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<int>> memo)
        {
            var ends = l.Ends != null && l.Ends.Count > 0 ? l.Ends : new List<string> { l.Host + ":" + l.Port };
            var res = ends.AsParallel().Select(e => memo.GetOrAdd((l.Udp ? "u:" : "t:") + e, k => new Lazy<int>(() => EndPing(e, l.Udp, src))).Value).ToList();
            return res.Where(x => x >= 0).DefaultIfEmpty(-1).Min();
        }
        static int EndPing(string e, bool udp, Src src)
        {
            int c = e.LastIndexOf(':'); if (c <= 0) return -1; int port; if (!int.TryParse(e.Substring(c + 1), out port)) return -1;
            var ip = Resolve(e.Substring(0, c).Trim('[', ']')); if (ip == null) return -1;
            int best = -1;
            for (int i = 0; i < 2; i++)
            {
                int ms = udp ? Icmp(ip, src) : TcpPing(ip, port, src);
                if (ms >= 0 && (best < 0 || ms < best)) best = ms;
            }
            return best;
        }
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern IntPtr IcmpCreateFile();
        [DllImport("iphlpapi.dll")] static extern bool IcmpCloseHandle(IntPtr h);
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern uint IcmpSendEcho2Ex(IntPtr h, IntPtr ev, IntPtr apc, IntPtr ctx, uint src, uint dst, byte[] data, ushort size, IntPtr opts, byte[] reply, uint replySize, uint timeout);
        static int Icmp(IPAddress ip, Src src)
        {
            if (ip.AddressFamily != AddressFamily.InterNetwork) return -1;
            var h = IcmpCreateFile(); if (h == IntPtr.Zero || h == (IntPtr)(-1)) return -1;
            try
            {
                var data = new byte[32]; var reply = new byte[256];
                uint s = src != null ? BitConverter.ToUInt32(src.Ip.GetAddressBytes(), 0) : 0, d = BitConverter.ToUInt32(ip.GetAddressBytes(), 0);
                if (IcmpSendEcho2Ex(h, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, s, d, data, (ushort)data.Length, IntPtr.Zero, reply, (uint)reply.Length, 2500) == 0) return -1;
                return BitConverter.ToUInt32(reply, 4) == 0 ? (int)BitConverter.ToUInt32(reply, 8) : -1;   // Status, RoundTripTime
            }
            catch { return -1; }
            finally { IcmpCloseHandle(h); }
        }
        static int TcpPing(IPAddress ip, int port, Src src)
        {
            try
            {
                using (var s = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
                {
                    if (src != null && ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(src.Index));   // IP_UNICAST_IF
                        s.Bind(new IPEndPoint(src.Ip, 0));
                    }
                    var sw = Stopwatch.StartNew(); var ar = s.BeginConnect(ip, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(2500) || !s.Connected) return -1;
                    s.EndConnect(ar); return (int)sw.ElapsedMilliseconds;
                }
            }
            catch { return -1; }
        }
        static int TcpPing(string host, int port)
        {
            try
            {
                using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    var sw = Stopwatch.StartNew(); var ar = s.BeginConnect(host, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(2500) || !s.Connected) return -1;
                    s.EndConnect(ar); return (int)sw.ElapsedMilliseconds;
                }
            }
            catch { return -1; }
        }

        // ---------- включение ----------
        bool incyNow, incyApp, incyChecking;
        bool IncyBlock() { return incyNow; }
        static bool IncyRunning() { return Process.GetProcessesByName("incy").Length > 0; }
        static bool IncyTun()
        {
            try { return NetworkInterface.GetAllNetworkInterfaces().Any(n => n.Name == "tun_incy" && n.OperationalStatus == OperationalStatus.Up); } catch { return false; }
        }
        // 11.12: другие похожие приложения. INCY знаем точно и отключаемся сами; остальных только предупреждаем:
        // программа может висеть у часов выключенной, решает человек. Процесс — «запущено», свой туннель-адаптер — «включено»
        static readonly string[][] OtherApps = {
            new[] { "Happ", "Happ" }, new[] { "v2rayN", "v2rayN" }, new[] { "Hiddify", "Hiddify" }, new[] { "nekoray", "NekoRay" }, new[] { "Throne", "Throne" },
            new[] { "clash-verge", "Clash Verge" }, new[] { "Clash Verge", "Clash Verge" }, new[] { "verge-mihomo", "Clash Verge" }, new[] { "Clash for Windows", "Clash for Windows" },
            new[] { "FlClash", "FlClash" }, new[] { "clash-nyanpasu", "Clash Nyanpasu" }, new[] { "karing", "Karing" }, new[] { "sing-box", "sing-box" },
            new[] { "AmneziaVPN", "Amnezia" }, new[] { "Outline", "Outline" }, new[] { "openvpn", "OpenVPN" }, new[] { "psiphon3", "Psiphon" }, new[] { "lantern", "Lantern" },
            new[] { "ProtonVPN", "Proton" }, new[] { "ProtonVPN.Client", "Proton" }, new[] { "AdGuardVpn", "AdGuard" }, new[] { "Windscribe", "Windscribe" },
            new[] { "NordVPN", "NordVPN" }, new[] { "ExpressVPN", "ExpressVPN" }, new[] { "Surfshark", "Surfshark" },
        };
        static readonly Regex TunSkip = new Regex(@"Niiiiii|tun_incy|Hyper-V|vEthernet|VirtualBox|VMware|Radmin|Hamachi|ZeroTier|Tailscale|Bluetooth|Miniport|Loopback|Teredo|6to4|ISATAP|IP-HTTPS", RegexOptions.IgnoreCase);
        static readonly Regex TunLike = new Regex(@"WireGuard|Amnezia|OpenVPN|TAP-Windows|WARP|Proton|Nord|Windscribe|AdGuard|Surfshark|ExpressVPN|Hiddify|Happ|Clash|Mihomo|sing-?box|Outline|Psiphon|Lantern|Wintun|\bTUN\b|Tunnel", RegexOptions.IgnoreCase);
        static string[] Others()      // [0] — что запущено (через запятую), [1] — "1", если включён чужой туннель
        {
            var names = new List<string>(); bool tun = false;
            foreach (var x in OtherApps) try { if (!names.Contains(x[1]) && Process.GetProcessesByName(x[0]).Length > 0) names.Add(x[1]); } catch { }
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    string t = ni.Name + " " + ni.Description; if (TunSkip.IsMatch(t)) continue;
                    var m = TunLike.Match(t); if (!m.Success) continue;
                    tun = true; string v = m.Value.ToLowerInvariant();
                    string nm = v == "warp" ? "Cloudflare WARP" : v == "tap-windows" ? "OpenVPN" : Regex.IsMatch(v, "wintun|tun|tunnel") ? ni.Name : names.FirstOrDefault(x => x.IndexOf(m.Value, StringComparison.OrdinalIgnoreCase) >= 0) ?? m.Value;
                    if (!names.Contains(nm)) names.Add(nm);
                }
            }
            catch { }
            return new[] { string.Join(", ", names), tun ? "1" : "" };
        }
        string otherKey = "", otherHidden = "";
        void ShowOthers(string[] o)
        {
            otherKey = o[0] + o[1]; var b = F<Border>("OtherBanner");
            if (o[0] == "" || otherHidden == otherKey || incyNow) { b.Visibility = Visibility.Collapsed; return; }
            bool many = o[0].Contains(",");
            F<TextBlock>("OtherText").Text = o[1] == "1"
                ? (many ? "Включены подключения в похожих приложениях: " : "Включено подключение в другом похожем приложении: ") + o[0] + ". Вместе они мешают друг другу — выключите " + (many ? "их" : "его") + ", чтобы всё работало как надо."
                : (many ? "Запущены похожие приложения: " : "Запущено похожее приложение: ") + o[0] + ". Если в " + (many ? "них" : "нём") + " включено подключение, выключите его — вместе они мешают друг другу.";
            if (b.Visibility != Visibility.Visible) Note("похожее приложение: " + o[0] + (o[1] == "1" ? " (свой туннель включён)" : ""));
            b.Visibility = Visibility.Visible;
        }
        // проверка INCY в фоне (перебор сетевых адаптеров долгий — не в окне)
        async Task Incy()
        {
            if (incyChecking) return; incyChecking = true;
            string[] oth = null;
            var r = await Task.Run(() => { bool a = IncyRunning(); oth = Others(); return new[] { a, a || IncyTun() }; });
            incyChecking = false; incyApp = r[0]; incyNow = r[1]; ShowOthers(oth);
            bool app = incyApp, b = incyNow;
            IncyBanner.Visibility = b ? Visibility.Visible : Visibility.Collapsed;
            PowerFit(b); PowerBtn.Opacity = b ? .5 : 1;
            if (!on && !busy) SubText.Text = b ? "Сначала закройте INCY" : Lines.Count == 0 ? "Добавьте сервер, чтобы подключиться" : "Нажмите, чтобы подключиться";
            IncyText.Text = app ? "INCY запущен и перехватывает трафик. Закройте его: щёлкните правой кнопкой по значку INCY у часов и выберите «Выход»."
                                : "Сетевой адаптер INCY ещё активен. Подождите несколько секунд.";
            if (b && on && !busy) { Note("запущен INCY — отключаюсь"); Disconnect(); }
        }

        async void Connect()
        {
            if (busy || on) return;
            await Incy(); if (incyNow) { Flash(); return; }
            if (F<Border>("OtherBanner").Visibility == Visibility.Visible) FlashOther();
            var l = Selected(); if (l == null) { OpenSheet(null); return; }
            if (Tun)
            {
                if (!System.IO.File.Exists(P("wintun.dll"))) { Toast2("Для режима TUN нужен файл wintun.dll рядом с приложением.", true); return; }
                if (!Admin) { Elevate(true); return; }
            }
            busy = true; SetBusy("Подключение…");
            try
            {
                Recover();
                var prev = SysProxy.Read();
                if (Convert.ToString(prev["srv"]).StartsWith("127.0.0.1:" + Int("http", 10871))) { prev["en"] = 0; prev["srv"] = ""; }
                await StartXray(l);
                bool env = OptEnvProxy.IsChecked == true && !Tun; if (env) prev["env"] = EnvProxy.Read();
                SaveState(prev, false); Guard(true);
                if (!Tun) SysProxy.Set(1, "127.0.0.1:" + curHttp, Bypass());   // в TUN весь трафик и так идёт в ядро
                if (env) { int hp = curHttp; await Task.Run(() => EnvProxy.Set(hp)); }
                bool dc = false;
                if (dcWant && Discord.Installed())
                {
                    SubText.Text = "Перезапуск Discord…";
                    int sp = curSocks; string r = await Task.Run(() => Discord.On(P("dvp"), sp)); dc = r == null; dcPhx = await Task.Run(() => Discord.Phoenix()); Note(r ?? DcNote());
                }
                SaveState(prev, dc); discordOn = dc;
                on = true; since = DateTime.Now; total = 0; Note("включено: " + l.Full + " · маршруты " + RouteCur(), "w");
                proxyAt = DateTime.Now; staleOff = false;
                SetOn(); Toast("Подключено", l.Name + (dc ? " · Discord через сервер" : "")); await Task.Delay(1200); SelfTest(); PingAll(true); ShowStale(); ShowPhx();
            }
            catch (Exception e)
            {
                var msg = e is CfgError ? "сервер или настройки не приняты: " + e.Message : e.Message;
                Toast("Не удалось подключиться", msg); Note("ошибка подключения: " + msg, "e"); ShutdownCore(); SetOff(); SubText.Text = "Не удалось подключиться"; Toast2("Не удалось подключиться. Попробуйте другой сервер — подробности в журнале.", true);
            }
            finally { busy = false; }
        }
        // конфиг собираем и проверяем (xray -test) до остановки прежнего: при ошибке старое продолжает работать
        async Task StartXray(Line l)
        {
            var sv = St.Srvs.FirstOrDefault(x => x.Key == l.Key); if (sv == null) throw new Exception("сервера нет в подписке — обновите подписки");
            var o = MakeOpt(); string geo;
            Dictionary<string, object> c;
            try { c = St.Build(sv, o, out geo); } catch (Exception e) { throw new CfgError("не собрать конфиг: " + e.Message); }
            var tmp = P("run.new.json"); System.IO.File.WriteAllText(tmp, Store.Json(c), new UTF8Encoding(false));
            string t = await Task.Run(() => Run(P("xray.exe"), "run -test -config \"" + tmp + "\"", 15000, geo));
            if (t == null || !t.Contains("Configuration OK"))
            {
                var last = (t ?? "нет ответа").Trim().Split('\n').Last().Trim(); int k = last.IndexOf("> "); if (k > 0) last = last.Substring(k + 2);
                throw new CfgError(last.Length > 240 ? last.Substring(last.Length - 240) : last);
            }
            bool pass = !o.Tun && o.Http == curHttp && o.Socks == curSocks && o.Api == apiPort && await Task.Run(() => PassPorts());
            if (!pass) KillXray();
            System.IO.File.Copy(tmp, P("run.json"), true); System.IO.File.Delete(tmp);
            if (!pass) { Rotate("xray.log"); Rotate("access.log"); }      // при передаче журнал ещё открыт у прежнего ядра
            var psi = new ProcessStartInfo(P("xray.exe"), "run -config \"" + P("run.json") + "\"") { WorkingDirectory = Dir, UseShellExecute = false, CreateNoWindow = true };
            psi.EnvironmentVariables["XRAY_LOCATION_ASSET"] = geo;
            xr = Process.Start(psi); Boost(xr, ProcessPriorityClass.High);
            int hp = o.Http;
            bool ok = await Task.Run(() => { for (int i = 0; i < 40; i++) { if (xr.HasExited) return false; if (TcpPing(IPAddress.Loopback, hp, null) >= 0) return true; Thread.Sleep(200); } return false; });
            if (!ok) { KillXray(); throw new Exception("ядро не запустилось, подробности в журнале"); }
            curHttp = o.Http; curSocks = o.Socks; apiPort = o.Api; curTun = o.Tun;
        }
        // 28.12 (T-69): голос Discord без обрыва. Discord раз в минуту сам переходит на новый путь UDP, поэтому прежнее ядро отдаёт порты новому
        // (api rmi) и доживает, пока голос не перейдёт, но не дольше KeepSec. Нет разговора, TUN, другие порты или ошибка — как раньше: сразу стоп
        const int KeepSec = 75;
        Process older; DateTime olderEnd; bool applyWait;
        [DllImport("iphlpapi.dll")] static extern uint GetExtendedUdpTable(IntPtr t, ref int size, bool order, int af, int cls, uint res);
        // путь голоса — порт UDP ядра на 127.0.0.1: SOCKS-вход открывает его только для Discord
        static bool Voice(Process p)
        {
            IntPtr m = IntPtr.Zero;
            try
            {
                if (p == null || p.HasExited) return false;
                int pid = p.Id, size = 0; GetExtendedUdpTable(IntPtr.Zero, ref size, false, 2, 1, 0);
                size += 4096; m = Marshal.AllocHGlobal(size);
                if (GetExtendedUdpTable(m, ref size, false, 2, 1, 0) != 0) return false;
                for (int i = 0, n = Marshal.ReadInt32(m); i < n; i++)      // строка: адрес, порт, PID
                    if (Marshal.ReadInt32(m, 4 + i * 12) == 0x0100007F && Marshal.ReadInt32(m, 12 + i * 12) == pid) return true;
            }
            catch { }
            finally { if (m != IntPtr.Zero) Marshal.FreeHGlobal(m); }
            return false;
        }
        bool PassPorts()
        {
            var p = xr; if (curTun || !Voice(p)) return false;
            Run(P("xray.exe"), "api rmi --server=127.0.0.1:" + apiPort + " socks-in http-in api-in", 3000);
            for (int i = 0; ; i++)
            {
                if (p.HasExited) return false;
                if (TcpPing(IPAddress.Loopback, curHttp, null) < 0 && TcpPing(IPAddress.Loopback, curSocks, null) < 0 && TcpPing(IPAddress.Loopback, apiPort, null) < 0) break;
                if (i >= 5) return false; Thread.Sleep(100);
            }
            DropOlder(); older = p; olderEnd = DateTime.Now.AddSeconds(KeepSec); return true;
        }
        void DropOlder()
        {
            var p = older; older = null; if (p == null) return;
            try { if (!p.HasExited) { p.Kill(); p.WaitForExit(3000); } } catch { }
        }
        // подписка сменилась сама, а в TUN два ядра не живут: подождать конца разговора
        void ApplyQuiet()
        {
            if (on && curTun && !dead && Voice(xr)) { applyWait = true; Note("идёт разговор в Discord — применю после него"); } else ApplySoon();
        }
        async Task Restart()
        {
            var l = Selected(); if (l == null) return; busy = true; dead = false; SetBusy("Переключение…");
            try
            {
                int oldSocks = curSocks;
                await StartXray(l); var st = LoadState(); if (st != null) { st["pid"] = xr.Id; Save(StateF, st); }
                if (!curTun) SysProxy.Set(1, "127.0.0.1:" + curHttp, Bypass());
                if (st != null && st.ContainsKey("env")) { int hp = curHttp; await Task.Run(() => EnvProxy.Set(hp)); }
                if (discordOn && oldSocks != curSocks) { int sp = curSocks; await Task.Run(() => Discord.On(P("dvp"), sp)); }
                since = DateTime.Now; total = 0; Note("подключено: " + l.Full, "w"); SetOn(); await Task.Delay(1200); Check();
                if (!updating && St.Subs.Any(x => x.Id != Store.Manual && Fresh(x))) await UpdateSubs(false, "*fresh");     // 12.12: подписку свежей, вдруг ключ сменился
            }
            catch (CfgError e)
            {
                Note("не принято, работает прежнее: " + e.Message, "e");
                if (xr != null && !xr.HasExited) { SetOn(); Toast2("Не удалось применить настройки. Работает прежний сервер.", true); Toast("Настройки не приняты", e.Message); }
                else { ShutdownCore(); on = false; SetOff(); }
            }
            catch (Exception e) { Note("ошибка переключения: " + e.Message, "e"); ShutdownCore(); on = false; SetOff(); SubText.Text = e.Message; }
            finally { busy = false; }
        }
        void ApplySoon() { if (on) applyAt = DateTime.Now.AddSeconds(1); }
        async void Disconnect()
        {
            if (busy) return; busy = true; SetBusy("Отключение…");
            await Task.Run(() => ShutdownCore());
            on = false; busy = false; discordOn = false; ShowPhx(); Note("отключено", "w"); SetOff(); Toast("Отключено", "Настройки прокси Windows восстановлены"); Check();
        }
        void Shutdown() { if (on || System.IO.File.Exists(StateF)) ShutdownCore(); on = false; }
        // выключение без окна: Discord обратно, прокси Windows и переменные прокси как были, свой xray остановить
        void ShutdownCore() { Undo(Dir, Int("http", 10871)); xr = null; older = null; }
        static void Undo(string dir, int http)
        {
            var sf = System.IO.Path.Combine(dir, "state.json"); Dictionary<string, object> st = null;
            try { if (System.IO.File.Exists(sf)) st = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(System.IO.File.ReadAllText(sf)); } catch { }
            try { if (st != null && st.ContainsKey("discord") && (bool)st["discord"]) Discord.Off(); } catch { }
            try { if (st != null) SysProxy.Set(Convert.ToInt32(st["en"]), Str(st, "srv"), Str(st, "ovr")); else if (Convert.ToString(SysProxy.Read()["srv"]).StartsWith("127.0.0.1:" + http)) SysProxy.Set(0, "", ""); } catch { }
            try { if (st != null && st.ContainsKey("env")) EnvProxy.Restore(st["env"]); else if (EnvProxy.Ours(http)) EnvProxy.Restore(null); } catch { }
            var mine = System.IO.Path.Combine(dir, "xray.exe");
            foreach (var p in Process.GetProcessesByName("xray"))
                try { if (string.Equals(p.MainModule.FileName, mine, StringComparison.OrdinalIgnoreCase)) { p.Kill(); p.WaitForExit(3000); } } catch { }
            try { System.IO.File.Delete(sf); } catch { }
            Discord.VoiceOff(System.IO.Path.Combine(dir, "dvp")); Guard(false);
        }
        // для «--restore»: порт HTTP из настроек, остальное — как при выключении
        public static void RestoreAll()
        {
            var dir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'); int http = 10871;
            try { var st = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(System.IO.File.ReadAllText(System.IO.Path.Combine(dir, "settings.json"))); int v; if (int.TryParse(Str(st, "http"), out v)) http = v; } catch { }
            Undo(dir, http);
        }
        // пока подключено — запись RunOnce: если ПК выключится без программы, при следующем входе настройки вернутся
        static void Guard(bool on)
        {
            try
            {
                using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\RunOnce"))
                    if (on) k.SetValue("NiiiiiiConnectRestore", "\"" + Exe + "\" --restore"); else if (k.GetValue("NiiiiiiConnectRestore") != null) k.DeleteValue("NiiiiiiConnectRestore");
            }
            catch { }
        }
        // после сбоя или выключения ПК: вернуть прокси и Discord, добить свой xray
        void Recover() { if (System.IO.File.Exists(StateF)) { Note("возврат настроек после прошлого сеанса"); ShutdownCore(); } else KillXray(); }
        void KillXray()
        {
            var mine = P("xray.exe");
            foreach (var p in Process.GetProcessesByName("xray"))
            {
                try { if (string.Equals(p.MainModule.FileName, mine, StringComparison.OrdinalIgnoreCase)) { p.Kill(); p.WaitForExit(3000); } } catch { }
            }
            xr = null; older = null;
        }

        // ---------- проверка и скорость ----------
        // заблокированный сайт идёт через выход, обычный на входе может уйти напрямую из России: проверяем оба,
        // если страны разные — показываем обе
        static readonly string[] BlockedHosts = { "chatgpt.com", "x.com" };
        string[] Trace(string host, bool via, int hp, int tries)
        {
            try
            {
                // несколько запросов по одному соединению: первый с установкой соединения и TLS, дальше чистая задержка; берём лучший
                string body = null; long best = -1;
                for (int i = 0; i < tries; i++)
                {
                    var q = (HttpWebRequest)WebRequest.Create("https://" + host + "/cdn-cgi/trace");
                    q.Proxy = via ? new WebProxy("127.0.0.1", hp) : null; q.Timeout = via ? 12000 : 4000; q.UserAgent = "curl/8"; q.KeepAlive = true;
                    var sw = Stopwatch.StartNew();
                    using (var resp = q.GetResponse()) using (var rd = new StreamReader(resp.GetResponseStream())) body = rd.ReadToEnd();
                    if (best < 0 || sw.ElapsedMilliseconds < best) best = sw.ElapsedMilliseconds;
                }
                var m = Regex.Match(body, @"loc=(\w+)");
                return new[] { m.Success ? m.Groups[1].Value : "?", best.ToString() };
            }
            catch (Exception e) { Note("проверка IP (" + host + "): " + e.Message); return null; }
        }
        async void Check()
        {
            CheckBtn.IsEnabled = false; SetExit("Проверка…"); ExitSub.Visibility = Visibility.Collapsed;
            bool via = on; int hp = curHttp;
            var res = await Task.Run(() =>
            {
                string[] bl = null;
                if (via) foreach (var h in BlockedHosts) { bl = Trace(h, true, hp, 2); if (bl != null) break; }
                var rest = Trace("www.cloudflare.com", via, hp, bl == null ? 2 : 1);
                return new[] { bl, rest };
            });
            string[] b = res[0], r = res[1], main = b ?? r; string sub = null, subLoc = null;
            if (b != null && r != null && r[0] != b[0]) { sub = "Остальное:"; subLoc = r[0]; }
            else if (b == null && r != null && via) sub = "Заблокированное: нет ответа";
            if (main == null) { ExitFlag.Visibility = Visibility.Collapsed; exitInfo = via ? "Нет ответа" : "Нет интернета"; }
            else
            {
                if (main[0] != "?") { ExitFlag.Source = Ui.Flag(main[0]); ExitFlag.Visibility = Visibility.Visible; } else ExitFlag.Visibility = Visibility.Collapsed;
                exitInfo = via ? Country(main[0]) + " · " + main[1] + " мс" : "Без сервера · " + Country(main[0]);      // 21.12: без сервера это не задержка
            }
            SetExit(exitInfo);
            if (sub != null)
            {
                ExitSubPre.Text = sub;
                ExitSubText.Text = subLoc != null ? " " + Country(subLoc) : "";
                ExitSub.Visibility = Visibility.Visible;
            }
            dead = via && on && b == null; ShowCab(); CheckBtn.IsEnabled = true; TrayText();
        }
        // самопроверка после включения: три адреса через свой прокси; итог — в журнал и в окно
        async void SelfTest()
        {
            var urls = new[] { "https://www.gstatic.com/generate_204", "https://ya.ru/", "https://chatgpt.com/cdn-cgi/trace" };
            int hp = curHttp;
            // до трёх попыток с паузой: сразу после включения ядро и Discord ещё перезапускаются
            Func<string, string> one = u =>
            {
                try
                {
                    var q = (HttpWebRequest)WebRequest.Create(u); q.Proxy = new WebProxy("127.0.0.1", hp); q.Timeout = 10000; q.AllowAutoRedirect = false; q.UserAgent = "curl/8";
                    var sw = Stopwatch.StartNew(); using (var r = (HttpWebResponse)q.GetResponse()) return u + " → " + (int)r.StatusCode + " за " + sw.ElapsedMilliseconds + " мс";
                }
                catch (WebException e) { var r = e.Response as HttpWebResponse; return u + " → " + (r != null ? ((int)r.StatusCode).ToString() + " (ответ есть)" : "ОШИБКА " + e.Status + ": " + e.Message); }
                catch (Exception e) { return u + " → ОШИБКА " + e.Message; }
            };
            var res = await Task.Run(() => urls.Select(u => { string r = null; for (int i = 0; i < 3; i++) { r = one(u); if (!r.Contains("ОШИБКА")) break; Thread.Sleep(1500); } return r; }).ToList());
            foreach (var r in res) Note("проверка: " + r);
            int bad = res.Count(r => r.Contains("ОШИБКА"));
            if (bad > 0 && on) { dead = true; ShowCab(); SetExit("Нет связи"); ExitFlag.Visibility = Visibility.Collapsed; ExitSub.Visibility = Visibility.Collapsed; Toast("Нет связи через сервер", "Подробности в журнале"); Toast2("Нет связи через сервер. Попробуйте другой.", true); }
            else Check();
        }
        static string Country(string c, bool lower) { var r = Country(c); return lower ? r : r; }
        static string Country(string c)
        {
            switch (c)
            {
                case "PL": return "Польша"; case "FI": return "Финляндия"; case "NL": return "Нидерланды"; case "DE": return "Германия";
                case "RU": return "Россия"; case "SE": return "Швеция"; case "EE": return "Эстония"; case "LV": return "Латвия"; case "LT": return "Литва";
                case "US": return "США"; case "FR": return "Франция"; case "GB": return "Великобритания"; case "TR": return "Турция"; case "KZ": return "Казахстан";
                case "AT": return "Австрия"; case "CH": return "Швейцария"; case "JP": return "Япония"; case "UA": return "Украина"; case "IT": return "Италия"; default: return c;
            }
        }
        void Tick()
        {
            tick++; if (!shot) ShowCab();
            if (!shot) { var f = P("add-link.txt"); if (System.IO.File.Exists(f)) { string u = null; try { u = System.IO.File.ReadAllText(f).Trim(); System.IO.File.Delete(f); } catch { } if (u != null) DeepAdd(u); } }
            if (tick % 3 == 0 && !shot) Incy();
            if ((tick % 5 == 2 || dcPhx && !curTun && tick % 2 == 0) && !shot) DcWatch();
            if (older != null && (DateTime.Now >= olderEnd || !Voice(older))) { bool late = DateTime.Now >= olderEnd; DropOlder(); Note(late ? "прежнее подключение закрыто" : "голос Discord перешёл на новое подключение"); }
            if (applyWait && (!on || dead || tick % 5 == 0 && !Voice(xr))) { applyWait = false; ApplySoon(); }
            if (on && !busy)
            {
                var t = DateTime.Now - since; var l = Selected();
                SubText.Text = string.Format("{0:00}:{1:00}:{2:00}", (int)t.TotalHours, t.Minutes, t.Seconds) + (l != null ? " · " + l.Name : "") + (curTun ? " · TUN" : "");
                if (xr != null && xr.HasExited) { Note("прокси остановился, подключение выключено", "e"); Disconnect(); return; }
                if (tick % 2 == 0 && W.IsVisible && W.WindowState != WindowState.Minimized) Stats();
            }
            if (CurPage == PageSet && SetLogTab.IsChecked == true && tick % 2 == 0 && W.IsVisible) ShowLog(true);
            if (tick % 30 == 15 && !shot && Long("logv") > 0 && !LogvOn()) LogvSet(false);     // «Подробно на час» истёк — обратно warning
            if (DateTime.Now >= applyAt && !busy) { applyAt = DateTime.MaxValue; if (on) { Note("применение изменений"); Restart(); } }
            if (tick % 60 == 30 && !shot && !updating)
            {
                if (St.Subs.Any(x => x.Id != Store.Manual && Due(x))) UpdateSubs(false, "*due");
            }
        }
        bool statsBusy; DateTime statsAt = DateTime.MinValue;
        async void Stats()
        {
            if (statsBusy) return; statsBusy = true;
            string o = await Task.Run(() => Run(P("xray.exe"), "api statsquery --server=127.0.0.1:" + apiPort + " -reset", 3000));
            statsBusy = false;
            var now = DateTime.Now; double sec = statsAt == DateTime.MinValue ? 2 : Math.Max(.5, (now - statsAt).TotalSeconds); statsAt = now;
            long up = 0, down = 0;
            try
            {
                var d = J.Deserialize<Dictionary<string, object>>(o ?? "{}");
                if (d != null && d.ContainsKey("stat"))
                    foreach (var s in Store.Arr(d["stat"]).OfType<Dictionary<string, object>>())
                    {
                        var n = Str(s, "name").Split(new[] { ">>>" }, StringSplitOptions.None);
                        if (n.Length < 4 || n[0] != "outbound" || n[1] == "direct" || n[1] == "block" || n[1] == "dns-out" || n[1] == "api") continue;
                        long v = s.ContainsKey("value") ? Convert.ToInt64(s["value"]) : 0;
                        if (n[3] == "uplink") up += v; else down += v;
                    }
            }
            catch { return; }
            total += up + down;
            if (sec > 8) { SpTotal.Text = Size(total); return; }          // окно было скрыто: скорость за паузу не показываем
            SpDown.Text = Speed(down / sec); SpUp.Text = Speed(up / sec); SpTotal.Text = Size(total);
            Push(down / sec, up / sec);
        }
        static string Speed(double b) { return b < 1024 * 1024 ? (b * 8 / 1000).ToString("0") + " кбит/с" : (b * 8 / 1e6).ToString("0.0") + " Мбит/с"; }
        static string Size(long b) { return b < 1 << 20 ? (b / 1024.0).ToString("0") + " КБ" : b < 1L << 30 ? (b / 1048576.0).ToString("0.0") + " МБ" : (b / 1073741824.0).ToString("0.00") + " ГБ"; }

        // ---------- вид ----------
        void SetOn()
        {
            Spin(false); Fade(F<Ellipse>("PowerOn"), 1, 320); PowerIcon.Stroke = Brushes.White;
            PowerGlow.BeginAnimation(UIElement.OpacityProperty, Glow());
            StatusText.Text = "Подключено"; SubText.Text = "00:00:00"; if (StatsBox.Visibility != Visibility.Visible) { StatsBox.Visibility = Visibility.Visible; Fade(StatsBox, 1, 300, 0); }
            Pills(); HistDown.Clear(); HistUp.Clear(); DrawChart(); TrayText(); Nav(true);
        }
        static DoubleAnimation Glow()
        {
            var a = new DoubleAnimation(.35, .8, TimeSpan.FromSeconds(2.4)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut } };
            Timeline.SetDesiredFrameRate(a, 24); return a;
        }
        void SetOff()
        {
            F<Border>("RestartBanner").Visibility = Visibility.Collapsed;
            Spin(false); PowerGlow.BeginAnimation(UIElement.OpacityProperty, null); PowerGlow.Opacity = 0;
            Fade(F<Ellipse>("PowerOn"), 0, 260); PowerIcon.Stroke = Ui.Icon;
            dead = false; StatusText.Text = "Отключено"; SubText.Text = Lines.Count == 0 ? "Добавьте сервер, чтобы подключиться" : "Нажмите, чтобы подключиться";
            SpDown.Text = "—"; SpUp.Text = "—"; SpTotal.Text = "—"; StatsBox.Visibility = Visibility.Collapsed;
            Pills(); HistDown.Clear(); HistUp.Clear(); DrawChart(); TrayText(); Nav(false);
        }
        static void Fade(UIElement el, double to, int ms, double from = -1)
        {
            var a = from >= 0 ? new DoubleAnimation(from, to, TimeSpan.FromMilliseconds(ms)) : new DoubleAnimation(to, TimeSpan.FromMilliseconds(ms));
            a.EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseOut }; el.BeginAnimation(UIElement.OpacityProperty, a);
        }
        void Pills()
        {
            ShowModeHint(); if (AppsList != null && !shot) ShowApps(null);
        }
        void SetBusy(string t)
        {
            PowerGlow.BeginAnimation(UIElement.OpacityProperty, null); PowerGlow.Opacity = .2;
            PowerIcon.Stroke = Ui.Acc; StatusText.Text = t; SubText.Text = Selected() != null ? Selected().Name : ""; Spin(true);
        }
        void Nav(bool v) { F<Ellipse>("NavDot").Fill = v ? Ui.Good : Ui.Edge; var t = F<TextBlock>("NavState"); t.Text = v ? "Подключено" : "Отключено"; t.Foreground = v ? Ui.Fg : Ui.Mut; }
        void Spin(bool v)
        {
            if (spin == v) return;
            spin = v; Fade(PowerWave, v ? 1 : 0, 260); Fade(PowerIcon, v ? 0 : 1, 260); Wave();
        }
        // «Волна» идёт, только пока подключаемся и окно видно: в трее и свёрнутом виде процессор не тратит; системное «без анимации» — знак стоит
        void Wave() { Ui.Wave(WaveMen, spin && W.IsVisible && W.WindowState != WindowState.Minimized && SystemParameters.ClientAreaAnimation); }
        void Scale(double k)
        {
            var a = new DoubleAnimation(k, TimeSpan.FromMilliseconds(140)) { EasingFunction = new QuadraticEase() };
            PowerScale.BeginAnimation(ScaleTransform.ScaleXProperty, a); PowerScale.BeginAnimation(ScaleTransform.ScaleYProperty, a);
        }
        void Push(double d, double u)
        {
            HistDown.Add(d); HistUp.Add(u);
            while (HistDown.Count > 60) { HistDown.RemoveAt(0); HistUp.RemoveAt(0); }
            DrawChart();
        }
        void DrawChart()
        {
            double w = Chart.ActualWidth, h = Chart.ActualHeight - 2; int n = HistDown.Count;
            if (w <= 0 || n < 2) { ChartFill.Data = ChartDown.Data = ChartUp.Data = null; return; }
            double max = Math.Max(Math.Max(HistDown.Max(), HistUp.Max()), 16 * 1024) * 1.15;
            Func<List<double>, bool, Geometry> geo = (hs, fill) =>
            {
                var g = new StreamGeometry();
                using (var c = g.Open())
                {
                    Func<int, Point> pt = i => new Point(w * (60 - n + i) / 59.0, 2 + h - h * hs[i] / max);
                    c.BeginFigure(fill ? new Point(pt(0).X, h + 2) : pt(0), fill, fill);
                    if (fill) c.LineTo(pt(0), false, false);
                    for (int i = 1; i < n; i++)
                    {
                        Point a = pt(i - 1), b = pt(i); double mx = (a.X + b.X) / 2;
                        c.BezierTo(new Point(mx, a.Y), new Point(mx, b.Y), b, true, true);
                    }
                    if (fill) c.LineTo(new Point(pt(n - 1).X, h + 2), false, false);
                }
                g.Freeze(); return g;
            };
            ChartFill.Data = geo(HistDown, true); ChartDown.Data = geo(HistDown, false); ChartUp.Data = geo(HistUp, false);
        }

        // значок у часов: щелчок — окно; правой кнопкой — своё меню (как в окне)
        [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
        void MakeTray()
        {
            Tray = new WF.NotifyIcon { Visible = true, Text = "Niiiiii Connect" };
            try { Tray.Icon = SD.Icon.ExtractAssociatedIcon(Exe); } catch { Tray.Icon = SD.SystemIcons.Application; }
            MakeTrayMenu();
            Tray.BalloonTipClicked += (s, e) => W.Dispatcher.BeginInvoke(new Action(ShowWin));
            Tray.MouseUp += (s, e) =>
            {
                if (e.Button == WF.MouseButtons.Left) W.Dispatcher.BeginInvoke(new Action(ShowWin));
                else if (e.Button == WF.MouseButtons.Right) W.Dispatcher.BeginInvoke(new Action(() => TrayAt(WF.Control.MousePosition)));
            };
            W.Closed += (s, e) => { Tray.Visible = false; Tray.Dispose(); };
        }
        void MakeTrayMenu()
        {
            // меню у часов открывается от невидимого окна-якоря 1×1 в точке щелчка (координаты в пикселях экрана), правым нижним углом к курсору;
            // у края экрана WPF берёт следующий вариант. Прежний способ (AbsolutePoint) считал точку от главного окна и уводил меню к нему.
            TrayMenu = new ContextMenu { Placement = System.Windows.Controls.Primitives.PlacementMode.Custom };
            TrayMenu.CustomPopupPlacementCallback = (ps, ts, off) => new[] {
                new System.Windows.Controls.Primitives.CustomPopupPlacement(new Point(-ps.Width + 6, -ps.Height + 6), System.Windows.Controls.Primitives.PopupPrimaryAxis.None),
                new System.Windows.Controls.Primitives.CustomPopupPlacement(new Point(-6, -ps.Height + 6), System.Windows.Controls.Primitives.PopupPrimaryAxis.None),
                new System.Windows.Controls.Primitives.CustomPopupPlacement(new Point(-ps.Width + 6, -6), System.Windows.Controls.Primitives.PopupPrimaryAxis.None) };
            TrayMenu.Closed += (s, e) => { if (trayAnchor != null) trayAnchor.Hide(); };
            TrayToggle = Item("Подключить", "\uE7E8", () => { if (on) Disconnect(); else Connect(); });
            TrayMenu.Items.Add(TrayToggle);
            TrayMenu.Items.Add(Item("Открыть", "\uE8A7", ShowWin));
            TrayMenu.Items.Add(new Separator());
            TrayMenu.Items.Add(Item("Отключить и выйти", "\uE7E8", () => W.Close()));
        }
        // точка курсора — в пикселях экрана; якорь ставим туда через SetWindowPos, без пересчёта масштаба
        Window trayAnchor;
        [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr a, int x, int y, int cx, int cy, uint f);
        void TrayAt(SD.Point pt)
        {
            if (trayAnchor == null)
            {
                trayAnchor = new Window { WindowStyle = WindowStyle.None, AllowsTransparency = true, Background = Brushes.Transparent, ShowInTaskbar = false, Topmost = true,
                    Width = 1, Height = 1, ResizeMode = ResizeMode.NoResize, Left = -32000, Top = -32000, Title = "" };
                TrayMenu.PlacementTarget = trayAnchor;
            }
            TrayMenu.IsOpen = false; trayAnchor.Show();
            var h = new WindowInteropHelper(trayAnchor).Handle;
            SetWindowPos(h, (IntPtr)(-1), pt.X, pt.Y, 1, 1, 0x0040);   // HWND_TOPMOST, SWP_SHOWWINDOW
            SetForegroundWindow(h);                                    // иначе меню не закроется щелчком мимо
            TrayMenu.IsOpen = true;
        }
        MenuItem Item(string text, string icon, Action act)
        {
            var mi = new MenuItem { Header = text, Tag = icon }; mi.Click += (s, e) => act(); return mi;
        }
        // 27.12 (T-65): тема — как в Windows, пока человек не выбрал другую; меняется сразу, окно не пересоздаётся
        Glow glow;
        void PickTheme(string t) { S["theme"] = t; SaveSettings(); Theme(false); }
        void Theme(bool first)
        {
            string t = Str(S, "theme"); bool l = t == "light" || t != "dark" && Ui.SysLight();
            F<RadioButton>(t == "light" ? "ThmLight" : t == "dark" ? "ThmDark" : "ThmSys").IsChecked = true;
            if (!first && l == Ui.Light) return;
            Ui.Theme(Application.Current.Resources, l); var b = F<Button>("ThmBtn"); b.Content = l ? "\uE708" : "\uE706"; b.ToolTip = l ? "Тёмная тема" : "Светлая тема";
            F<Border>("Root").Background = acrylic ? Ui.Br(l ? "#B8F4F2FA" : "#B8100E1A") : Ui.Key("Base"); glow.Theme(l); if (!first) Glass.Tone(W);
        }
        void Repaint(bool acrylic)
        {
            W.Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
            {
                try
                {
                    if (!W.IsVisible || W.WindowState == WindowState.Minimized) return;
                    Glass.Apply(W, acrylic);
                    if (W.WindowState == WindowState.Normal && !double.IsNaN(W.Width)) { double w0 = W.Width; W.Width = w0 + 1; W.UpdateLayout(); W.Width = w0; }
                    W.InvalidateVisual(); W.UpdateLayout();
                }
                catch { }
            }));
        }
        void ShowWin() { W.Show(); if (W.WindowState == WindowState.Minimized) W.WindowState = WindowState.Normal; W.Activate(); }
        void TrayText()
        {
            if (Tray == null) return;
            var l = Selected(); var t = "Niiiiii Connect · " + (on ? "подключено" + (l != null ? " · " + l.Name : "") : "отключено");
            Tray.Text = t.Length > 63 ? t.Substring(0, 63) : t;
            TrayToggle.Header = on ? "Отключить" : "Подключить";
        }
        void Toast(string title, string text)
        {
            if (Tray != null && !W.IsVisible) Tray.ShowBalloonTip(3000, title, text, WF.ToolTipIcon.None);
        }
        // короткое сообщение внизу окна
        int snackN;
        async void Toast2(string text, bool bad = false)
        {
            var b = F<Border>("Snack"); F<TextBlock>("SnackText").Text = text; F<TextBlock>("SnackText").Foreground = bad ? Ui.Bad : Ui.Fg;
            int n = ++snackN; b.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(1, TimeSpan.FromMilliseconds(160)));
            await Task.Delay(bad ? 6000 : 3200); if (n != snackN) return;
            b.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, TimeSpan.FromMilliseconds(300)));
        }
        async void FlashOther() { var b = F<Border>("OtherBanner"); for (int i = 0; i < 3; i++) { b.Opacity = .4; await Task.Delay(120); b.Opacity = 1; await Task.Delay(120); } }
        async void Flash() { for (int i = 0; i < 3; i++) { IncyBanner.Opacity = .4; await Task.Delay(120); IncyBanner.Opacity = 1; await Task.Delay(120); } }

        // ---------- экраны ----------
        void Go(FrameworkElement page)
        {
            if (page == CurPage) return;
            foreach (var p in new[] { PageMain, PageLines, PageSubs, PageLists, PageSet }) p.Visibility = p == page ? Visibility.Visible : Visibility.Collapsed;
            bool fwd = page != PageMain; CurPage = page;
            F<FrameworkElement>("BrandBox").Visibility = fwd ? Visibility.Collapsed : Visibility.Visible;
            F<FrameworkElement>("BackBox").Visibility = fwd ? Visibility.Visible : Visibility.Collapsed;
            F<Button>("SetBtn").Visibility = page == PageSet ? Visibility.Collapsed : Visibility.Visible;
            F<TextBlock>("PageTitle").Text = page == PageLines ? "Все серверы" : page == PageSubs ? "Подписки" : page == PageLists ? "Маршрутизация" : page == PageSet ? "Настройки" : "";
            if (page == PageSubs) ShowSubs();
            if (page == PageLines) { var sel = Selected(); if (sel != null) LinesList.ScrollIntoView(sel); }
            if (page == PageSet) SetPane();
            Appear(page, fwd ? 14 : -14);
        }
        void Back() { Go(CurPage == PageSubs && prevLines ? PageLines : PageMain); prevLines = false; }
        bool prevLines;
        // ядро — фоновый процесс: когда игра на переднем плане, Windows снижает ему частоту (EcoQoS) и приоритет, и тормозит весь трафик
        // через сервер (Discord, браузер). Поднимаем приоритет и отключаем энергосбережение для процесса
        [StructLayout(LayoutKind.Sequential)] struct PowerThrottling { public uint Version, ControlMask, StateMask; }
        [DllImport("kernel32.dll")] static extern bool SetProcessInformation(IntPtr h, int cls, ref PowerThrottling info, int size);
        static void Boost(Process p, ProcessPriorityClass pc)
        {
            try { p.PriorityClass = pc; } catch { }
            try { var t = new PowerThrottling { Version = 1, ControlMask = 1 | 4, StateMask = 0 }; SetProcessInformation(p.Handle, 4, ref t, Marshal.SizeOf(typeof(PowerThrottling))); } catch { }   // EXECUTION_SPEED | IGNORE_TIMER_RESOLUTION: выкл
        }
        // ---------- игры напрямую ----------
        // папки игр: библиотеки Steam (libraryfolders.vdf), установки Epic (манифесты), обычные папки EA, Ubisoft, GOG, Riot.
        // Путь — в настоящем регистре букв: правило Xray его различает
        static List<string> GameDirs()
        {
            var l = new List<string>();
            try
            {
                var sp = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Valve\Steam", "SteamPath", null) as string;
                var libs = new List<string>(); if (!string.IsNullOrEmpty(sp)) libs.Add(sp);
                var vdf = sp == null ? null : System.IO.Path.Combine(sp, @"steamapps\libraryfolders.vdf");
                if (vdf != null && System.IO.File.Exists(vdf))
                    foreach (Match m in Regex.Matches(System.IO.File.ReadAllText(vdf), "\"path\"\\s+\"([^\"]+)\"")) libs.Add(m.Groups[1].Value.Replace(@"\\", @"\"));
                foreach (var b in libs) l.Add(System.IO.Path.Combine(b, @"steamapps\common"));
            }
            catch { }
            try
            {
                var man = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Epic\EpicGamesLauncher\Data\Manifests");
                if (Directory.Exists(man))
                    foreach (var f in Directory.GetFiles(man, "*.item"))
                    {
                        var m = Regex.Match(System.IO.File.ReadAllText(f), "\"InstallLocation\"\\s*:\\s*\"([^\"]+)\"");
                        if (m.Success) l.Add(m.Groups[1].Value.Replace(@"\\", @"\").Replace('/', '\\'));
                    }
            }
            catch { }
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            foreach (var d in new[] { pf + @"\Epic Games", pf + @"\EA Games", pf + @"\Electronic Arts", pf86 + @"\Ubisoft\Ubisoft Game Launcher\games", pf86 + @"\GOG Galaxy\Games", @"C:\Riot Games", pf + @"\Riot Games" }) l.Add(d);
            return l.Select(RealCase).Where(d => d != null).Select(d => d.TrimEnd('\\') + @"\").Distinct(StringComparer.Ordinal).ToList();
        }
        static string RealCase(string p)
        {
            try
            {
                p = System.IO.Path.GetFullPath(p.Replace('/', '\\')); if (!Directory.Exists(p)) return null;
                var parts = p.TrimEnd('\\').Split('\\'); var cur = parts[0].ToUpperInvariant() + @"\";
                for (int i = 1; i < parts.Length; i++)
                {
                    var hit = Directory.GetDirectories(cur, parts[i]).FirstOrDefault();
                    cur = hit ?? System.IO.Path.Combine(cur, parts[i]);
                }
                return cur;
            }
            catch { return null; }
        }
        // ---------- режим TUN ----------
        bool curTun;
        bool Tun { get { return OptTun != null && OptTun.IsChecked == true; } }
        static bool Admin { get { try { return new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator); } catch { return false; } } }
        // переключатель на главном экране (11.12): Прокси или TUN
        void TunPillUpd()
        {
            var on1 = new LinearGradientBrush(Color.FromRgb(0x7A, 0x5C, 0xE6), Color.FromRgb(0xB0, 0x56, 0xA8), 0); on1.Freeze();
            foreach (var x in new[] { new { B = F<Button>("SegProxy"), A = !Tun }, new { B = F<Button>("SegTun"), A = Tun } })
            {
                x.B.Background = x.A ? (Brush)on1 : Brushes.Transparent;
                x.B.Foreground = x.A ? Brushes.White : Ui.Mut;
            }
        }
        // 11.12: известные программы, найденные на ПК, попадают в список один раз (дальше список целиком в руках человека).
        // Через сервер — то, что из России не работает или работает плохо; торренты — напрямую, им на сервере не место
        // известные программы, которым в России нужен сервер (и торренты — напрямую). Путь: обычный, с «*» вместо папки версии
        // или «pkg:Пакет\файл» — программа из Microsoft Store (папку берём из реестра, саму папку WindowsApps читать нельзя)
        static readonly string[][] KnownApps = {
            new[] { "proxy", @"%APPDATA%\Telegram Desktop\Telegram.exe", @"%ProgramW6432%\Telegram Desktop\Telegram.exe", @"pkg:TelegramMessengerLLP.TelegramDesktop\Telegram.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\AnthropicClaude\claude.exe", @"pkg:Claude\app\claude.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Programs\cursor\Cursor.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Programs\Windsurf\Windsurf.exe" },
            new[] { "proxy", @"%APPDATA%\Spotify\Spotify.exe", @"pkg:SpotifyAB.SpotifyMusic\Spotify.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Figma\Figma.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\slack\slack.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Programs\signal-desktop\Signal.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\WhatsApp\WhatsApp.exe", @"pkg:5319275A.WhatsAppDesktop\WhatsApp.Root.exe" },
            new[] { "direct", @"%ProgramW6432%\qBittorrent\qbittorrent.exe", @"%ProgramFiles(x86)%\qBittorrent\qbittorrent.exe" },
            new[] { "direct", @"%APPDATA%\uTorrent\uTorrent.exe", @"%APPDATA%\uTorrent Web\utweb.exe" },
            new[] { "direct", @"%APPDATA%\BitTorrent\BitTorrent.exe" },
            new[] { "direct", @"%ProgramW6432%\Transmission\transmission-qt.exe" },
            new[] { "direct", @"%ProgramW6432%\Tixati\tixati.exe" },
            // 11.12, 1.1.10: ИИ и другие заблокированные
            new[] { "proxy", @"pkg:OpenAI.ChatGPT-Desktop\app\ChatGPT.exe", @"%LOCALAPPDATA%\Programs\ChatGPT\ChatGPT.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Programs\Perplexity\Perplexity.exe", @"%LOCALAPPDATA%\Programs\perplexity-desktop\Perplexity.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Programs\Kiro\Kiro.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Programs\Zed\Zed.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Programs\Warp\warp.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Programs\Notion\Notion.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Grammarly\DesktopIntegrations\Grammarly.Desktop.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\JetBrains\Toolbox\bin\jetbrains-toolbox.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Viber\Viber.exe" },
            new[] { "proxy", @"%LOCALAPPDATA%\Roblox\Versions\*\RobloxPlayerBeta.exe" },
        };
        static string KnownPath(string[] k)
        {
            foreach (var c in k.Skip(1))
                try
                {
                    if (c.StartsWith("pkg:"))
                    {
                        var i = c.IndexOf('\\'); var pk = c.Substring(4, i - 4) + "_";
                        using (var r = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"))
                            foreach (var n in r == null ? new string[0] : r.GetSubKeyNames())
                            {
                                if (!n.StartsWith(pk, StringComparison.OrdinalIgnoreCase)) continue;
                                using (var q = r.OpenSubKey(n)) { var root = q == null ? null : q.GetValue("PackageRootFolder") as string; if (root != null) return System.IO.Path.Combine(root, c.Substring(i + 1)); }
                            }
                        continue;
                    }
                    var e = Environment.ExpandEnvironmentVariables(c); if (e.Contains("%")) continue;
                    var st = e.IndexOf("\\*\\");
                    if (st > 0)
                    {
                        var d = e.Substring(0, st); if (!System.IO.Directory.Exists(d)) continue;
                        var f = System.IO.Directory.GetDirectories(d).OrderByDescending(x => System.IO.Directory.GetLastWriteTimeUtc(x)).Select(x => System.IO.Path.Combine(x, e.Substring(st + 3))).FirstOrDefault(System.IO.File.Exists);
                        if (f != null) return f; continue;
                    }
                    if (System.IO.File.Exists(e)) return e;
                }
                catch { }
            return null;
        }
        static string KnownName(string[] k) { return System.IO.Path.GetFileName(k[1]).ToLowerInvariant(); }
        // программы по умолчанию: при каждом запуске добавляем найденные известные, которых ещё не предлагали
        // (удалённую человеком повторно не добавляем: имя запоминается в appsSeeded)
        void SeedApps()
        {
            if (shot) return; int n = 0;
            var seeded = new HashSet<string>(S.ContainsKey("appsSeeded") && S["appsSeeded"] is System.Collections.IEnumerable && !(S["appsSeeded"] is string) ? ((System.Collections.IEnumerable)S["appsSeeded"]).Cast<object>().Select(x => x + "") : new string[0], StringComparer.OrdinalIgnoreCase);
            if (!S.ContainsKey("appsSeeded") && S.ContainsKey("appsSeed")) foreach (var k in KnownApps.Take(14)) seeded.Add(KnownName(k));   // до 1.1.10 предлагали первые 14
            foreach (var k in KnownApps)
            {
                var nm = KnownName(k); if (seeded.Contains(nm)) continue;
                var f = KnownPath(k); if (f == null) continue;
                seeded.Add(nm);
                if (St.L.Apps.Any(x => string.Equals(System.IO.Path.GetFileName(x.Path), System.IO.Path.GetFileName(f), StringComparison.OrdinalIgnoreCase)) || Discord.Mine(f)) continue;
                St.L.Apps.Add(new AppRule { Path = f, Name = AppName(f), Mode = k[0] }); n++;
            }
            S["appsSeed"] = true; S["appsSeeded"] = seeded.OrderBy(x => x).ToList(); SaveSettings();
            if (n > 0) { St.Save(); Note("программы по умолчанию: добавлено " + n); }
        }
        // 11.12, 1.1.10: автообновление. Установленная программа сама скачивает новый выпуск с GitHub, сверяет SHA-256
        // по списку сумм выпуска и ставит его, когда минуту не подключена или 10 минут никто не трогает компьютер (тогда переподключается).
        // Переносная (не в папке установщика) только сообщает о новой версии.
        const string Repo = "Niiiiiiku/niiiiii-connect"; string updSetup, updVer; bool updBusy;
        static bool Installed { get { try { return string.Equals(System.IO.Path.GetDirectoryName(Exe), System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "Niiiiii Connect"), StringComparison.OrdinalIgnoreCase); } catch { return false; } } }
        const string SignMod = "86E85FAC01A6CDFEBABB21BD16E25C4FCC419FE9DFC025583C6DA22766981901AE04FD0F44496049D6100CE1861002ED4BA6F3E4EC0B91748EB4949E3510028258DC17121739252DCDE8EB074B272772A7216BECC2DAEBEF925F98652AC8D1ECA867D1F6E4B091FE90E3FE74980767E008E01A46CEE55446A9D16157BBF32AF34D7E7268A0D2089D98A4F7753ED461549CBFF738B903798594ADFEEDC4E4A0BDA8CE5B0FE41729944A2AA76AB0773335D48B07CAB7B9673056BB569148CD71D8A443412728C1C011FF31DD50F616580D046873848CAABF553DCDC1E1A4245C5BAD9C7D666FD032917B33ABDAD3926682A7C8E7F0282F25F50F91AE5BBD7266997A3C1AE91FF0303ABA70729EFE6B6B9DB00BC0E2CEEE15C2915742EDBD9B6C7BEEB983DB5157908874177A2632DEC6C83E43A35647D948922039E517B17B342A97BE19D2E5774DCB612A3443E4B4B951335F6DAADD2663A55322CA5DB1441E16F91E4302EBEBF58D03FCFAE4925C5104F1D70BC843351380E40CC328FB6D091F";      // открытый ключ подписи выпусков (apps/publish/release-sign.pub), RSA-3072, e=65537
        static bool SignOk(byte[] data, byte[] sig)
        {
            try
            {
                var m = new byte[SignMod.Length / 2]; for (int i = 0; i < m.Length; i++) m[i] = Convert.ToByte(SignMod.Substring(i * 2, 2), 16);
                using (var r = new RSACryptoServiceProvider()) { r.ImportParameters(new RSAParameters { Modulus = m, Exponent = new byte[] { 1, 0, 1 } }); return r.VerifyData(data, "SHA256", sig); }
            }
            catch { return false; }
        }
        static string HttpGet(string u)
        {
            var q = (HttpWebRequest)WebRequest.Create(u); q.UserAgent = "NiiiiiiConnect"; q.Timeout = 20000;
            using (var r = q.GetResponse()) using (var sr = new System.IO.StreamReader(r.GetResponseStream())) return sr.ReadToEnd();
        }
        // 12.12: последняя версия. Сначала страница выпуска (переадресация на …/tag/vX): у неё нет предела API GitHub в 60 запросов в час
        // с адреса (общие сети, мобильные операторы), API — запасной путь
        static string Latest()
        {
            try
            {
                var q = (HttpWebRequest)WebRequest.Create("https://github.com/" + Repo + "/releases/latest"); q.Method = "HEAD"; q.AllowAutoRedirect = false; q.UserAgent = "NiiiiiiConnect"; q.Timeout = 20000;
                using (var r = (HttpWebResponse)q.GetResponse()) { var m = Regex.Match(r.Headers["Location"] ?? "", @"/tag/v?(\d+\.\d+\.\d+)"); if (m.Success) return m.Groups[1].Value; }
            }
            catch { }
            var a = Regex.Match(HttpGet("https://api.github.com/repos/" + Repo + "/releases/latest"), "\"tag_name\"\\s*:\\s*\"v?(\\d+\\.\\d+\\.\\d+)\"");
            if (!a.Success) throw new Exception("GitHub не назвал версию");
            return a.Groups[1].Value;
        }
        // manual — кнопка «Проверить» в настройках (12.12, владелец: «надо ручное везде»): и при выключенном автообновлении, с ответом; найденное ставит сразу
        async void UpdCheck(bool manual = false)
        {
            var res = F<TextBlock>("UpdRes");
            if (manual && updSetup != null) { UpdInstall(); return; }
            if (!manual && updSetup != null) { UpdAsk(); return; }          // 13.12: скачанное, но отложенное — напомнить раз в 6 часов
            if (shot || updBusy || updSetup != null || (!manual && !Flag("autoupd", true))) return; updBusy = true;
            if (manual) { res.Text = "Проверка…"; F<Button>("UpdNowBtn").IsEnabled = false; }
            try
            {
                var cur = Assembly.GetExecutingAssembly().GetName().Version; bool inst = Installed;
                var r = await Task.Run(() =>
                {
                    var v = Latest();
                    if (new Version(v) <= new Version(cur.Major, cur.Minor, cur.Build)) return null;
                    if (!inst) return new[] { v, "" };
                    string name = "NiiiiiiConnect-Setup-" + v + ".exe", bas = "https://github.com/" + Repo + "/releases/download/v" + v + "/";
                    byte[] sums, sig;          // 11.12, аудит 7.14: список сумм подписан ключом владельца (client/release-sign.pem); без подписи не ставим
                    using (var w = new WebClient()) { w.Headers["User-Agent"] = "NiiiiiiConnect"; sums = w.DownloadData(bas + "SHA256SUMS.txt"); w.Headers["User-Agent"] = "NiiiiiiConnect"; sig = w.DownloadData(bas + "SHA256SUMS.txt.sig"); }
                    if (!SignOk(sums, sig)) throw new Exception("подпись выпуска не совпала");
                    var want = Regex.Match(Encoding.UTF8.GetString(sums), "([0-9a-f]{64})\\s+\\*?" + Regex.Escape(name));
                    if (!want.Success) throw new Exception("в выпуске нет контрольной суммы");
                    var f = System.IO.Path.Combine(System.IO.Path.GetTempPath(), name);
                    using (var w = new WebClient()) { w.Headers["User-Agent"] = "NiiiiiiConnect"; w.DownloadFile(bas + name, f); }
                    string got; using (var h = System.Security.Cryptography.SHA256.Create()) using (var fs = System.IO.File.OpenRead(f)) got = BitConverter.ToString(h.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
                    if (got != want.Groups[1].Value) { try { System.IO.File.Delete(f); } catch { } throw new Exception("контрольная сумма не совпала"); }
                    return new[] { v, f };
                });
                if (r == null) { if (manual) res.Text = "У вас последняя версия " + cur.Major + "." + cur.Minor + "." + cur.Build; return; }
                if (r[1] == "") { Note("есть версия " + r[0]); if (manual) res.Text = "Есть версия " + r[0] + ": скачайте установщик на GitHub"; if (Txt("updSaid", "") != r[0]) { S["updSaid"] = r[0]; SaveSettings(); Toast2("Вышла версия " + r[0] + ": скачайте установщик на GitHub, дальше приложение будет обновляться автоматически"); } return; }
                updVer = r[0]; updSetup = r[1]; Note("обновление " + updVer + " скачано и проверено, спрашиваю, ставить ли");
                if (manual) res.Text = "Найдена версия " + updVer + ". Установить?";
                UpdAsk();
            }
            catch (Exception e) { Note("проверка обновлений: " + e.Message); if (manual) res.Text = "Не удалось проверить: " + e.Message; }
            finally { updBusy = false; if (manual) F<Button>("UpdNowBtn").IsEnabled = true; }
        }
        // 13.12 (владелец: «после проверки должны быть уведомления об установке да/нет»): раньше скачанное ставилось само, когда
        // компьютер свободен; теперь — полоса «Вышла версия … Установить? [Установить] [Не сейчас]», а если окно в трее — уведомление
        void UpdAsk()
        {
            if (updSetup == null) return;
            F<TextBlock>("UpdText").Text = "Вышла версия " + updVer + ". Установить сейчас? Приложение перезапустится" + (on ? ", подключение восстановится автоматически." : ".") + (Voice(xr) ? " Разговор в Discord прервётся." : "");
            F<Border>("UpdBanner").Visibility = Visibility.Visible; F<Button>("UpdNowBtn").Content = "Установить";
            if (!W.IsVisible || W.WindowState == WindowState.Minimized) Toast("Вышла версия " + updVer, "Нажмите, чтобы открыть приложение и установить");
        }
        void UpdInstall()
        {
            F<Border>("UpdBanner").Visibility = Visibility.Collapsed;
            var f = updSetup; updSetup = null; if (f == null || !System.IO.File.Exists(f)) return;
            Note("установка обновления " + updVer + (on ? " и переподключение" : ""));
            try { Process.Start(new ProcessStartInfo(f, "/quiet /run" + (W.IsVisible ? "" : " /hidden") + (on ? " /connect" : "")) { UseShellExecute = false }); }
            catch (Exception e) { Note("обновление не запустилось: " + e.Message); return; }
            W.Close();
        }
        [StructLayout(LayoutKind.Sequential)] struct LastInput { public uint Size, Time; }
        [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LastInput i);
        static int IdleSec() { var i = new LastInput { Size = 8 }; return GetLastInputInfo(ref i) ? (int)(((uint)Environment.TickCount - i.Time) / 1000) : 0; }
        // ---------- Discord: новый (Phoenix) и обновления (T-95) ----------
        bool dcPhx, dcBusy; int dcVoice;     // dcVoice — голос нового Discord: 0 — он закрыт, 1 — через сервер, 2 — модуль не загрузился
        string DcNote() { return !dcPhx ? "Discord: чат, голос и стримы через сервер" : curTun ? "новый Discord: чат, голос и стримы через сервер (TUN)" : dcVoice == 0 ? "новый Discord: чат через сервер, голосовой модуль — когда Discord откроется" : dcVoice == 1 ? "новый Discord: чат, голос и стримы через сервер" : "новый Discord: чат через сервер, а голос и стримы — нет: " + Discord.VoiceErr; }
        // полоса «включить TUN?»: голосовой модуль в новый Discord не загрузился; после «Не сейчас» — снова через две недели
        void ShowPhx()
        {
            bool v = on && dcWant && discordOn && dcPhx && !curTun && dcVoice == 2 && Long("phxNo") < DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 14 * 86400; var b = F<Border>("PhxBanner");
            if (v == (b.Visibility == Visibility.Visible)) return;
            b.Visibility = v ? Visibility.Visible : Visibility.Collapsed;
            if (v && (!W.IsVisible || W.WindowState == WindowState.Minimized)) Toast("Голос в новом Discord", "Он не идёт через сервер, поможет режим TUN. Нажмите, чтобы открыть приложение");
        }
        // раз в 5 с: человек перешёл на другой Discord или прежний обновился
        async void DcWatch()
        {
            if (dcBusy || busy || !on || !discordOn) return; dcBusy = true;
            try
            {
                bool x = false; string k = null; int sp = curSocks, vc = 0; bool tun = curTun;
                await Task.Run(() => { x = Discord.Phoenix(); if (tun) return; if (x) vc = Discord.VoiceLoad(P("dvp"), sp); else k = Discord.Keep(P("dvp"), sp); });
                if (!on || !discordOn || curTun) Discord.VoiceOff(P("dvp"));     // выключили, пока загружали
                if (!on || busy) return;
                if (x != dcPhx || vc != dcVoice) { dcPhx = x; dcVoice = vc; Note(DcNote()); ShowApps(null); ShowPhx(); }
                if (k == null) return;
                Note("Discord: голосовой модуль поставлен в новую версию" + (k == "restart" ? ", нужен перезапуск Discord" : ""));
                if (k == "restart") { if (W.IsVisible && W.WindowState != WindowState.Minimized) Toast2("Перезапустите Discord, чтобы голос шёл через сервер."); else Toast("Перезапустите Discord", "Тогда голос пойдёт через сервер"); }
            }
            finally { dcBusy = false; }
        }
        async void SetTun(bool v)
        {
            S["tun"] = v; SaveSettings(); Note("режим TUN: " + (v ? "вкл" : "выкл"));
            TunPillUpd();
            if (v && !System.IO.File.Exists(P("wintun.dll"))) { Toast2("Для режима TUN нужен файл wintun.dll рядом с приложением.", true); return; }
            if (!on) { Toast2(v ? "Режим TUN включится при подключении" : "Режим TUN выключен"); return; }
            if (v && !Admin) { if (!Elevate(true)) { OptTun.IsChecked = false; S["tun"] = false; SaveSettings(); TunPillUpd(); } return; }     // отказ в правах: остаёмся в прокси, и видно, что в прокси
            Disconnect(); for (int i = 0; i < 100 && (on || busy); i++) await Task.Delay(100);
            Connect();
        }
        // права администратора: запускаем себя заново через UAC и выходим; новая копия ждёт, пока эта освободит мьютекс, и подключается
        bool Elevate(bool connect)
        {
            var args = "--elevated" + (connect ? " --connect" : "") + (W.IsVisible ? "" : " --autostart");
            try { Process.Start(new ProcessStartInfo(Exe, args) { Verb = "runas", UseShellExecute = true }); }
            catch (System.ComponentModel.Win32Exception) { Toast2("Без прав администратора режим TUN не включить.", true); return false; }
            Note("перезапуск с правами администратора для TUN"); W.Close(); return true;
        }
        void RtPane()
        {
            F<FrameworkElement>("RtSitesPane").Visibility = RtAppsTab.IsChecked == true ? Visibility.Collapsed : Visibility.Visible;
            F<FrameworkElement>("RtAppsPane").Visibility = RtAppsTab.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        }

        // ---------- свои программы ----------
        async void SetEnvProxy(bool v)
        {
            S["envProxy"] = v; SaveSettings(); if (!on) return;
            var st = LoadState(); if (st == null) return;
            if (v && !st.ContainsKey("env"))
            {
                st["env"] = EnvProxy.Read(); Save(StateF, st); int hp = curHttp; await Task.Run(() => EnvProxy.Set(hp));
                Note("переменные прокси для программ: включены"); proxyAt = DateTime.Now; staleOff = false;
                if (!ShowStale()) Toast2("Включено. Программы, открытые раньше, возьмут прокси после перезапуска.");
            }
            else if (!v && st.ContainsKey("env"))
            {
                var pv = st["env"]; st.Remove("env"); Save(StateF, st); await Task.Run(() => EnvProxy.Restore(pv));
                Note("переменные прокси для программ: выключены"); Toast2("Выключено");
            }
        }
        static string ModeName(string m) { return m == "direct" ? "Напрямую" : m == "block" ? "Блокировать" : "Через сервер"; }
        void ShowApps(IEnumerable<AppRule> src)
        {
            Apps.Clear();
            if (Discord.Installed())
            {
                var dx = Discord.Exe();
                Apps.Add(new AppView { Dc = true, R = new AppRule { Path = dx, Name = "Discord", Mode = dcWant ? "proxy" : "direct" }, Name = "Discord", Icon = AppIcon(dx),
                    Hint = dcWant ? (on && discordOn && dcPhx && !curTun && dcVoice == 2 ? "Чат через сервер · голос только в TUN" : "Через сервер · чат, голос и стримы") + (on && !discordOn ? " · после переподключения" : "") : "Напрямую",
                    ModeBrush = dcWant ? Ui.Acc : Ui.Good });
            }
            foreach (var r in src ?? St.L.Apps)
                Apps.Add(new AppView { R = r, Name = r.Name, Icon = AppIcon(r.Path),
                    Hint = ModeName(r.Mode) + " · " + System.IO.Path.GetFileName(r.Path) + (System.IO.File.Exists(r.Path) ? "" : " · файл не найден"),
                    ModeBrush = r.Mode == "direct" ? Ui.Good : r.Mode == "block" ? Ui.Bad : Ui.Acc });
            int own = Apps.Count(x => !x.Dc);
            var em = F<TextBlock>("AppsEmpty"); em.Visibility = own == 0 ? Visibility.Visible : Visibility.Collapsed; em.Margin = new Thickness(0, Apps.Count > 0 ? 84 : 0, 0, 0);
            AppsList.VerticalAlignment = own == 0 ? VerticalAlignment.Top : VerticalAlignment.Stretch;
            AppsList.Visibility = Apps.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        }
        ImageSource AppIcon(string path)
        {
            ImageSource im; if (icons.TryGetValue(path ?? "", out im)) return im;
            try { using (var ic = SD.Icon.ExtractAssociatedIcon(path)) { var bs = Imaging.CreateBitmapSourceFromHIcon(ic.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions()); bs.Freeze(); im = bs; } } catch { im = null; }
            icons[path ?? ""] = im; return im;
        }
        static string AppName(string path)
        {
            try
            {
                var fi = FileVersionInfo.GetVersionInfo(path);
                foreach (var n in new[] { fi.FileDescription, fi.ProductName }) if (!string.IsNullOrWhiteSpace(n) && n.Trim().Length <= 40) return n.Trim();
            }
            catch { }
            return System.IO.Path.GetFileNameWithoutExtension(path);
        }
        void AddApp(string path)
        {
            if (St.L.Apps.Any(x => string.Equals(x.Path, path, StringComparison.OrdinalIgnoreCase)) || Discord.Mine(path)) { Toast2("Эта программа уже в списке"); return; }
            var r = new AppRule { Path = path, Name = AppName(path), Mode = "proxy" };
            St.L.Apps.Add(r); St.Save(); ShowApps(null); ApplySoon(); Note("программа: " + System.IO.Path.GetFileName(path) + " → через сервер");
            Toast2("Добавлено: " + r.Name);
        }
        void AppAddMenu(Button from)
        {
            var m = Menu(from, false);
            m.Items.Add(Item("Выбрать файл…", "\uE8E5", () =>
            {
                var d = new Microsoft.Win32.OpenFileDialog { Filter = "Программы (*.exe)|*.exe", Title = "Выберите программу", InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) };
                if (d.ShowDialog(W) == true) AddApp(d.FileName);
            }));
            // открытые сейчас программы с окнами
            var me = Exe; var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase); var run = new List<string[]>();
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.MainWindowHandle == IntPtr.Zero) continue; var f = p.MainModule.FileName;
                    if (string.Equals(f, me, StringComparison.OrdinalIgnoreCase) || f.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase) || !seen.Add(f)) continue;
                    if (St.L.Apps.Any(x => string.Equals(x.Path, f, StringComparison.OrdinalIgnoreCase)) || Discord.Mine(f)) continue;
                    run.Add(new[] { AppName(f), f });
                }
                catch { }
            }
            // установленные известные программы, которых нет в списке (например, удалённые раньше)
            var known = KnownApps.Where(k => k[0] == "proxy").Select(KnownPath).Where(f => f != null && !St.L.Apps.Any(x => string.Equals(System.IO.Path.GetFileName(x.Path), System.IO.Path.GetFileName(f), StringComparison.OrdinalIgnoreCase)) && !run.Any(x => string.Equals(x[1], f, StringComparison.OrdinalIgnoreCase))).ToList();
            if (known.Count > 0)
            {
                m.Items.Add(new Separator()); m.Items.Add(new MenuItem { Header = "Обычно нужны через сервер", IsEnabled = false });
                foreach (var f0 in known.OrderBy(AppName)) { var f = f0; m.Items.Add(Item(AppName(f), "", () => AddApp(f))); }
            }
            if (run.Count > 0)
            {
                m.Items.Add(new Separator());
                foreach (var x in run.OrderBy(x => x[0]).Take(12)) { var f = x[1]; m.Items.Add(Item(x[0], "", () => AddApp(f))); }
            }
            m.IsOpen = true;
        }
        void AppMenu(FrameworkElement from, AppView v)
        {
            var m = Menu(from, false); var r = v.R;
            if (v.Dc)
            {
                var a1 = Item("Через сервер", "", () => SetDiscord(true)); a1.IsChecked = dcWant; m.Items.Add(a1);
                var a2 = Item("Напрямую", "", () => SetDiscord(false)); a2.IsChecked = !dcWant; m.Items.Add(a2);
                m.Items.Add(new Separator());
                m.Items.Add(Item("Запустить Discord", "\uE768", () => LaunchDiscord()));
                m.Items.Add(Item("Показать в папке", "\uE838", () => { try { Process.Start("explorer.exe", "/select,\"" + r.Path + "\""); } catch { } }));
                m.IsOpen = true; return;
            }
            foreach (var md in new[] { "proxy", "direct", "block" })
            {
                var mode = md; var mi = Item(ModeName(md), "", () => { r.Mode = mode; St.Save(); ShowApps(null); ApplySoon(); Note("программа: " + System.IO.Path.GetFileName(r.Path) + " → " + ModeName(mode).ToLowerInvariant()); });
                mi.IsChecked = r.Mode == md; m.Items.Add(mi);
            }
            m.Items.Add(new Separator());
            m.Items.Add(Item("Запустить через подключение", "\uE768", () => Launch(r)));
            m.Items.Add(Item("Показать в папке", "\uE838", () => { try { Process.Start("explorer.exe", "/select,\"" + r.Path + "\""); } catch { } }));
            m.Items.Add(new Separator());
            m.Items.Add(Item("Убрать из списка", "\uE74D", () => { St.L.Apps.Remove(r); St.Save(); ShowApps(null); ApplySoon(); }));
            m.IsOpen = true;
        }
        // ---------- перезапуск программ, открытых до подключения (11.12) ----------
        // Свои программы «через сервер», открытые раньше подключения, прокси не возьмут: переменные и --proxy-server читаются
        // при запуске. Программы на Chromium/Electron берут прокси Windows на ходу, в TUN весь трафик и так идёт в ядро —
        // им перезапуск не нужен. Сами ничего не закрываем: показываем полосу с кнопкой
        DateTime proxyAt = DateTime.MaxValue; bool staleOff;
        List<KeyValuePair<AppRule, List<Process>>> Stale()
        {
            var o = new List<KeyValuePair<AppRule, List<Process>>>();
            if (!on || Tun) return o;
            var via = PidsViaProxy(curHttp, curSocks);       // 11.12: уже ходит через прокси (Telegram берёт прокси Windows на ходу) — перезапуск не нужен
            foreach (var r in St.L.Apps)
            {
                if (r.Mode != "proxy" || !System.IO.File.Exists(r.Path) || string.Equals(r.Path, Exe, StringComparison.OrdinalIgnoreCase)) continue;
                if (Chromium(System.IO.Path.GetDirectoryName(r.Path))) continue;
                var ps = new List<Process>();
                foreach (var p in Process.GetProcessesByName(System.IO.Path.GetFileNameWithoutExtension(r.Path)))
                    try { if (string.Equals(p.MainModule.FileName, r.Path, StringComparison.OrdinalIgnoreCase) && p.StartTime < proxyAt) ps.Add(p); } catch { }
                if (ps.Any(p => via.Contains(p.Id))) continue;
                if (ps.Count > 0) o.Add(new KeyValuePair<AppRule, List<Process>>(r, ps));
            }
            return o;
        }
        [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr t, ref int size, bool order, int af, int cls, uint res);
        // процессы, у которых есть соединение с нашим прокси на 127.0.0.1 (таблица TCP с владельцами, IPv4)
        static HashSet<int> PidsViaProxy(int http, int socks)
        {
            var r = new HashSet<int>(); int sz = 0;
            try
            {
                GetExtendedTcpTable(IntPtr.Zero, ref sz, false, 2, 5, 0); if (sz <= 0) return r;
                var buf = Marshal.AllocHGlobal(sz);
                try
                {
                    if (GetExtendedTcpTable(buf, ref sz, false, 2, 5, 0) != 0) return r;
                    int n = Marshal.ReadInt32(buf);
                    for (int i = 0; i < n; i++)
                    {   // MIB_TCPROW_OWNER_PID: state, local addr, local port, remote addr, remote port, pid — по 4 байта
                        var row = IntPtr.Add(buf, 4 + i * 24);
                        int port = (Marshal.ReadByte(row, 16) << 8) | Marshal.ReadByte(row, 17);
                        if (Marshal.ReadInt32(row, 12) == 0x0100007F && (port == http || port == socks)) r.Add(Marshal.ReadInt32(row, 20));
                    }
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            catch { }
            return r;
        }
        bool ShowStale()
        {
            var b = F<Border>("RestartBanner"); var st = staleOff ? null : Stale();
            if (st == null || st.Count == 0) { b.Visibility = Visibility.Collapsed; return false; }
            var names = st.Select(x => x.Key.Name).ToList();
            F<TextBlock>("RestartText").Text = (names.Count == 1 ? names[0] + " открыта" : string.Join(", ", names.Take(3)) + (names.Count > 3 ? " и ещё " + (names.Count - 3) : "") + " открыты")
                + " до подключения и идёт напрямую. Перезапустить?";
            if (names.Count > 1) F<TextBlock>("RestartText").Text = F<TextBlock>("RestartText").Text.Replace("идёт", "идут");
            b.Visibility = Visibility.Visible; return true;
        }
        // закрываем вежливо (как крестиком окна): программа может спросить о несохранённом. Не закрылась за 8 с — не трогаем
        async void RestartStale()
        {
            var st = Stale(); var btn = F<Button>("RestartBtn"); btn.IsEnabled = false; var left = new List<string>();
            try
            {
                foreach (var x in st)
                {
                    foreach (var p in x.Value) { try { if (!p.CloseMainWindow()) { } } catch { } }
                    bool gone = await Task.Run(() => x.Value.All(p => { try { return p.WaitForExit(8000); } catch { return true; } }));
                    if (!gone) { left.Add(x.Key.Name); Note("перезапуск: " + x.Key.Name + " не закрылась, оставил"); continue; }
                    await Task.Delay(400); Note("перезапуск через подключение: " + System.IO.Path.GetFileName(x.Key.Path)); Launch(x.Key);
                }
            }
            finally { btn.IsEnabled = true; }
            if (left.Count > 0) Toast2("Не закрылась: " + string.Join(", ", left) + " — видимо, свернулась в значок у часов. Выйдите из неё через этот значок и запустите из «Программ».", true);
            ShowStale();
        }
        // запуск с переменными прокси (и --proxy-server для программ на Chromium/Electron): так через подключение идут и те, что не берут прокси Windows
        async void Launch(AppRule r)
        {
            if (!System.IO.File.Exists(r.Path)) { Toast2("Файл программы не найден", true); return; }
            bool running = Process.GetProcessesByName(System.IO.Path.GetFileNameWithoutExtension(r.Path)).Any(p => { try { return string.Equals(p.MainModule.FileName, r.Path, StringComparison.OrdinalIgnoreCase); } catch { return false; } });
            if (running) { Toast2(r.Name + " уже открыта. Закройте её и нажмите ▶ снова.", true); return; }
            if (!on) { Connect(); for (int i = 0; i < 120 && !on; i++) { await Task.Delay(150); if (!busy && !on && i > 3) break; } if (!on) return; }
            try
            {
                if (Admin) { Process.Start("explorer.exe", "\"" + r.Path + "\""); Note("запуск (без прав администратора): " + System.IO.Path.GetFileName(r.Path)); Toast2("Запущено: " + r.Name); return; }
                var dir = System.IO.Path.GetDirectoryName(r.Path); var u = EnvProxy.Url(curHttp);
                var psi = new ProcessStartInfo(r.Path) { UseShellExecute = false, WorkingDirectory = dir };
                psi.EnvironmentVariables["HTTP_PROXY"] = u; psi.EnvironmentVariables["HTTPS_PROXY"] = u; psi.EnvironmentVariables["NO_PROXY"] = "localhost,127.0.0.1,::1";
                if (Chromium(dir)) psi.Arguments = "--proxy-server=\"" + u + "\"";
                Process.Start(psi); Note("запуск через подключение: " + System.IO.Path.GetFileName(r.Path)); Toast2("Запущено: " + r.Name);
            }
            catch (Exception e) { Note("запуск " + System.IO.Path.GetFileName(r.Path) + ": " + e.Message); Toast2("Не удалось запустить: " + e.Message, true); }
        }
        // Discord запускается своим Update.exe; через сервер он пойдёт, если подключено и выбран режим «через сервер»
        async void LaunchDiscord()
        {
            if (Discord.Running()) { Toast2("Discord уже открыт"); return; }
            if (dcWant && !on) { Connect(); for (int i = 0; i < 120 && !on; i++) { await Task.Delay(150); if (!busy && !on && i > 3) break; } }
            await Task.Run(() => Discord.Start()); Toast2("Запускаю Discord");
        }
        static bool Chromium(string dir)
        {
            try { return System.IO.File.Exists(System.IO.Path.Combine(dir, @"resources\app.asar")) || System.IO.Directory.GetFiles(dir, "*.pak").Length > 0; } catch { return false; }
        }
        void SetPane()
        {
            SetGenPane.Visibility = SetGenTab.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            SetNetPane.Visibility = SetNetTab.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            LogPane.Visibility = SetLogTab.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            if (SetLogTab.IsChecked == true) ShowLog();
        }
        static void Appear(FrameworkElement el, double dx)
        {
            var tt = el.RenderTransform as TranslateTransform; if (tt == null) { tt = new TranslateTransform(); el.RenderTransform = tt; }
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            tt.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(dx, 0, TimeSpan.FromMilliseconds(220)) { EasingFunction = ease });
            el.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(180)));
        }
        // «+»: способы добавить сервер
        void AddMenu(Button from)
        {
            var m = Menu(from, false);
            string clip = ""; try { if (Clipboard.ContainsText()) clip = Clipboard.GetText().Trim(); } catch { }
            bool clipOk = Store.IsLink(clip) || Regex.IsMatch(clip, "^https?://\\S+$", RegexOptions.IgnoreCase);
            var paste = Item(clipOk ? "Вставить из буфера" : "Вставить из буфера — там нет ссылки", "\uE77F", () => { AddBox.Text = clip; OpenSheet(null); Add(); });
            paste.IsEnabled = clipOk; m.Items.Add(paste);
            m.Items.Add(Item("Ссылка подписки", "\uE71B", () => OpenSheet("Ссылка подписки")));
            m.Items.Add(Item("Ссылки серверов", "\uE774", () => OpenSheet("Ссылки серверов")));
            if (IncyImportable()) m.Items.Add(Item("Импорт из INCY", "\uE8B5", () => ImportIncy(true)));
            m.Items.Add(new Separator());
            m.Items.Add(Item("Управление подписками", "\uE8FD", () => Go(PageSubs)));
            m.IsOpen = true;
        }
        void GroupMenu(Button from, string group)
        {
            var l = Lines.FirstOrDefault(x => x.Group == group); if (l == null) return; var id = l.SubId; var sub = St.Get(id); if (sub == null) return;
            var m = from != null ? Menu(from, false) : new ContextMenu { Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint };
            if (id == Store.Manual) m.Items.Add(Item("Добавить серверы…", "\uE710", () => F<Button>("SubsAddBtn").RaiseEvent(new RoutedEventArgs(Button.ClickEvent))));
            else
            {
                m.Items.Add(Item("Обновить" + (sub.Updated > 0 ? " · обновлена " + Ago(sub.Updated) : ""), "\uE72C", () => UpdateSubs(true, id)));
                if (Regex.IsMatch(sub.Web ?? "", "^https://")) m.Items.Add(Item("Кабинет", "\uE774", () => { try { Process.Start(sub.Web); } catch { } }));
                if (Regex.IsMatch(sub.Support ?? "", "^https://")) m.Items.Add(Item("Поддержка", "\uE8F2", () => { try { Process.Start(sub.Support); } catch { } }));
            }
            m.Items.Add(new Separator());
            m.Items.Add(Item(id == Store.Manual ? "Удалить все свои серверы…" : "Удалить подписку…", "\uE74D", () =>
            {
                Go(PageSubs); prevLines = true; var v = SubViews.FirstOrDefault(x => x.Id == id); foreach (var x in SubViews) x.Confirm = false; if (v != null) v.Confirm = true;
            }));
            m.IsOpen = true;
        }
        void LineMenu(FrameworkElement from, Line l)
        {
            var m = new ContextMenu { PlacementTarget = from, Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint };
            m.Items.Add(Item(Selected() == l ? (on ? "Подключено" : "Выбран") : "Выбрать", "\uE73E", () => { LinesList.SelectedItem = l; }));
            m.Items.Add(Item("Проверить задержку", "\uE916", () => RealDelayAll()));
            if (l.SubId == Store.Manual)
                m.Items.Add(Item("Удалить сервер", "\uE74D", () =>
                {
                    if (MessageBox.Show(W, "Удалить сервер «" + l.Name + "»?", "Niiiiii Connect", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
                    bool cur = Selected() == l; St.Srvs.RemoveAll(x => x.Sub == Store.Manual && x.Key == l.Key); St.Save(); Note("сервер удалён: " + l.Full);
                    LoadLines(); ShowSubs(); if (cur && on) { if (Selected() == null) Disconnect(); else ApplySoon(); }
                }));
            else m.Items.Add(Item("Подписка «" + l.Group + "»…", "\uE712", () => GroupMenu(null, l.Group)));
            m.IsOpen = true;
        }
        // меню по центру кнопки (не зависит от системной настройки «меню слева/справа»)
        static ContextMenu Menu(FrameworkElement from, bool above)
        {
            var m = new ContextMenu { PlacementTarget = from, Placement = System.Windows.Controls.Primitives.PlacementMode.Custom };
            m.CustomPopupPlacementCallback = (ps, ts, off) => new[] { new System.Windows.Controls.Primitives.CustomPopupPlacement(
                new Point((ts.Width - ps.Width) / 2, above ? -ps.Height + 6 : ts.Height - 2), System.Windows.Controls.Primitives.PopupPrimaryAxis.Horizontal) };
            return m;
        }
        void ModeMenu(Button from)
        {
            var m = Menu(from, true);
            var cur = Routing.Builtin(RouteCur()) ? Txt("mode", "sub") : "";
            foreach (var x in new[] { new[] { "sub", "По подписке", "ModeSub" }, new[] { "split", "Только заблокированное", "ModeSplit" }, new[] { "global", "Весь трафик", "ModeGlobal" } })
            {
                var name = x[2]; var mi = Item(x[1], "", () => F<RadioButton>(name).IsChecked = true); mi.IsChecked = cur == x[0]; m.Items.Add(mi);
            }
            m.Items.Add(new Separator());
            m.Items.Add(Item("Правила для сайтов…", "\uE774", () => { RtSitesTab.IsChecked = true; Go(PageLists); }));
            m.Items.Add(Item("Программы…", "\uE71D", () => { RtAppsTab.IsChecked = true; Go(PageLists); }));
            m.Items.Add(new Separator());
            var tm = Item("Режим TUN", "", () => { OptTun.IsChecked = !Tun; SetTun(OptTun.IsChecked == true); }); tm.IsChecked = Tun; m.Items.Add(tm);
            m.IsOpen = true;
        }
        void OpenSheet(string title)
        {
            SheetTitle.Text = title ?? "Добавить"; AddHint.Foreground = Ui.Mut;
            AddHint.Text = "Ссылка подписки или серверов. Ctrl\u2060+\u2060Enter — добавить.";
            if (Sheet.Visibility == Visibility.Visible) return;
            Sheet.Visibility = Visibility.Visible;
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            SheetMove.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(60, 0, TimeSpan.FromMilliseconds(240)) { EasingFunction = ease });
            Sheet.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(180)));
            W.Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(() => { AddBox.Focus(); AddBox.CaretIndex = AddBox.Text.Length; }));
        }
        void CloseSheet()
        {
            if (Sheet.Visibility != Visibility.Visible) return;
            var a = new DoubleAnimation(0, TimeSpan.FromMilliseconds(150)); a.Completed += (s, e) => { Sheet.BeginAnimation(UIElement.OpacityProperty, null); Sheet.Visibility = Visibility.Collapsed; };
            Sheet.BeginAnimation(UIElement.OpacityProperty, a);
        }
        // Discord — строка в «Программах» (через сервер — DLL discord-voice-proxy, с голосом и стримами; напрямую — без них); при подключении применяется сразу
        async void SetDiscord(bool v)
        {
            S["discord"] = v; dcWant = v; SaveSettings(); ShowApps(null);
            if (!on || busy || v == discordOn) { if (!on) Toast2(v ? "Discord пойдёт через сервер при подключении" : "Discord будет работать напрямую"); return; }
            busy = true; Toast2("Перезапуск Discord…");
            int sp = curSocks; string r = await Task.Run(() => { if (v) return Discord.On(P("dvp"), sp); Discord.Off(); Discord.VoiceOff(P("dvp")); return null; }); dcPhx = await Task.Run(() => Discord.Phoenix());
            discordOn = v && r == null; var st = LoadState(); if (st != null) { st["discord"] = discordOn; Save(StateF, st); }
            Note(r ?? (v ? DcNote() : "Discord: напрямую")); busy = false; ShowApps(null); ShowPhx();
            Toast2(r ?? (discordOn ? "Discord идёт через сервер" : "Discord работает напрямую"), r != null);
        }
        /// <summary>21.12: журналы росли без предела; больше 512 КБ — прошлая часть остаётся в name.1</summary>
        void Rotate(string name)
        {
            try { var f = new FileInfo(P(name)); if (!f.Exists || f.Length < 512 * 1024) return; System.IO.File.Delete(P(name + ".1")); f.MoveTo(P(name + ".1")); } catch { }
        }
        // ---------- журнал (1.2.0): записи программы с уровнем и источником + xray.log и access.log ядра ----------
        // уровни: e «Ошибки», w «Важное», i «Всё», d «Отладка». Экран показывает без вырезания (журнал на ПК самого человека),
        // «Скопировать» и «Поделиться» — через Routing.Mask: ссылки, ключи, адреса, почта, имена входов и хостов подписок
        public class LogItem { public long T; public string Lv, Src, M; }
        void Note(string s) { Note(s, "i"); }
        void Note(string s, string lv)
        {
            var now = DateTime.Now;
            lock (Events) { Events.Add(new LogItem { T = Store.Now(), Lv = lv, Src = "app", M = s }); if (Events.Count > 500) Events.RemoveAt(0); }
            if (!shot) Rotate("app.log");
            if (!shot) try { System.IO.File.AppendAllText(P("app.log"), now.ToString("dd.MM HH:mm:ss") + "  " + s + Environment.NewLine, Encoding.UTF8); } catch { }
        }
        static readonly Dictionary<string, string> XLv = new Dictionary<string, string> { { "Error", "e" }, { "Warning", "w" }, { "Info", "i" }, { "Debug", "d" } };
        static readonly Dictionary<string, int> LvN = new Dictionary<string, int> { { "e", 0 }, { "w", 1 }, { "i", 2 }, { "d", 3 } };
        static readonly Regex XLine = new Regex(@"^([0-9]{4})/([0-9]{2})/([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)? (?:\[([A-Za-z]+)\] )?(.*)$");
        string Tail(string name, int size)
        {
            try
            {
                using (var f = new FileStream(P(name), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (f.Length > size) f.Seek(-size, SeekOrigin.End);
                    return new StreamReader(f, Encoding.UTF8).ReadToEnd();
                }
            }
            catch { return ""; }
        }
        /// <summary>записи программы и ядра (xray.log, access.log — последние 400 строк каждого) по времени, не больше 800</summary>
        public List<LogItem> LogItems()
        {
            List<LogItem> r; lock (Events) r = new List<LogItem>(Events);
            foreach (var name in new[] { "xray.log", "access.log" })
            {
                var ls = Tail(name, 128 * 1024).Split('\n');
                foreach (var l in ls.Skip(Math.Max(0, ls.Length - 400)))
                {
                    var m = XLine.Match(l.TrimEnd('\r')); if (!m.Success) continue;
                    long t; try { t = (long)(new DateTime(int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value), int.Parse(m.Groups[3].Value), int.Parse(m.Groups[4].Value), int.Parse(m.Groups[5].Value), int.Parse(m.Groups[6].Value), DateTimeKind.Local).ToUniversalTime() - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds; } catch { continue; }
                    string lv; if (!XLv.TryGetValue(m.Groups[7].Value, out lv)) lv = "i";
                    r.Add(new LogItem { T = t, Lv = lv, Src = "core", M = m.Groups[8].Value });
                }
            }
            r = r.OrderBy(x => x.T).ToList();      // устойчивая: записи одного времени — в прежнем порядке
            return r.Skip(Math.Max(0, r.Count - 800)).ToList();
        }
        /// <summary>выборка для экрана: lv e|w|i|d — этот уровень и важнее; q — поиск по тексту без учёта регистра</summary>
        public List<LogItem> LogPick(string lv, string q)
        {
            int lim; if (lv == null || !LvN.TryGetValue(lv, out lim)) lim = 2; q = (q ?? "").ToLowerInvariant();
            return LogItems().Where(x => { int n; if (!LvN.TryGetValue(x.Lv ?? "", out n)) n = 2; return n <= lim && (q == "" || x.M.ToLowerInvariant().Contains(q)); }).ToList();
        }
        /// <summary>текст записей: «дд.ММ чч:мм:сс  уровень  программа|ядро  текст», как log_text эталона</summary>
        public static string LogText(IEnumerable<LogItem> items)
        {
            var lvt = new Dictionary<string, string> { { "e", "ошибка" }, { "w", "важное" }, { "i", "инфо" }, { "d", "отладка" } };
            var sb = new StringBuilder();
            foreach (var x in items)
            {
                string t; if (!lvt.TryGetValue(x.Lv ?? "", out t)) t = "инфо";
                if (sb.Length > 0) sb.Append('\n');
                sb.Append(new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMilliseconds(x.T).ToLocalTime().ToString("dd.MM HH:mm:ss")).Append("  ").Append(t).Append("  ").Append(x.Src == "core" ? "ядро" : "приложение").Append("  ").Append(x.M);
            }
            return sb.ToString();
        }
        /// <summary>имена для вырезания: адреса входов всех серверов и хосты подписок</summary>
        public List<string> MaskHosts()
        {
            var r = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var sv in St.Srvs) foreach (var e in Store.Ends(sv)) { int k = e.LastIndexOf(':'); var h = (k > 0 ? e.Substring(0, k) : e).Trim('[', ']'); if (h != "") r.Add(h); }
            foreach (var sb in St.Subs) { try { if (!string.IsNullOrEmpty(sb.Url)) r.Add(new Uri(sb.Url).Host); } catch { } }
            return r.ToList();
        }
        /// <summary>«Скопировать»: выбранные записи текстом, с вырезанным (Routing.Mask)</summary>
        public string LogCopy(string lv, string q) { return Routing.Mask(LogText(LogPick(lv, q)), MaskHosts()); }
        [DllImport("shell32.dll")] static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);
        static string Downloads()
        {
            try
            {
                IntPtr p; if (SHGetKnownFolderPath(new Guid("374DE290-123F-4565-9164-39C4925E467B"), 0, IntPtr.Zero, out p) == 0)
                { var d = Marshal.PtrToStringUni(p); Marshal.FreeCoTaskMem(p); if (Directory.Exists(d)) return d; }
            }
            catch { }
            var h = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile); var dl = System.IO.Path.Combine(h, "Downloads");
            return Directory.Exists(dl) ? dl : h;
        }
        /// <summary>«Поделиться»: файл niiiiii-log-ггггММдд-ччмм.txt (с вырезанным) в «Загрузках», Проводник открывается на нём; ответ — путь файла</summary>
        public string LogShare(string lv, string q)
        {
            var f = System.IO.Path.Combine(Downloads(), "niiiiii-log-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".txt");
            System.IO.File.WriteAllText(f, LogCopy(lv, q) + "\n", new UTF8Encoding(false));
            try { Process.Start("explorer.exe", "/select,\"" + f + "\""); } catch { }
            Note("журнал сохранён: " + System.IO.Path.GetFileName(f));
            return f;
        }
        /// <summary>уровень показа на текущем экране журнала (сегменты Ошибки/Важное/Всё/Отладка)</summary>
        string LogLv() { var v = Txt("logLv", "i"); return LvN.ContainsKey(v) ? v : "i"; }
        void ShowLog() { ShowLog(false); }
        // auto: обновление раз в 2 с — не при «Паузе» и не пока человек прокрутил список вверх
        void ShowLog(bool auto)
        {
            if (LogQ == null) return;
            if (auto && (logPause || LogBox.VerticalOffset + LogBox.ViewportHeight < LogBox.ExtentHeight - 24)) { LogvHint(); return; }
            var q = LogQ.Text.Trim(); var it = LogPick(LogLv(), q); var t = LogText(it.Skip(Math.Max(0, it.Count - 300)));
            if (LogvOn()) t = "Подробный журнал до " + new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMilliseconds(Long("logv")).ToLocalTime().ToString("HH:mm") + "\n\n" + t;
            if (it.Count == 0) t = q != "" ? "Ничего не найдено" : "Журнал пуст";
            t = t.Replace("\n", Environment.NewLine);
            if (LogBox.Text != t) { LogBox.Text = t; LogBox.ScrollToEnd(); }
            LogvHint();
        }

        // ---------- экран «Маршруты» (1.2.0): карточки профилей, «Расширенные» (редактор своего профиля), импорт; журнал ----------
        static readonly string[][] BinCards = {
            new[] { "sub", "Как в подписке", "Российское напрямую, остальное через сервер, как задано подпиской." },
            new[] { "blocked", "Заблокированное", "Через сервер только заблокированное, остальное напрямую." },
            new[] { "all", "Весь трафик", "Всё через сервер, кроме домашней сети." } };
        static readonly string[] ListKeys = { "Direct", "Proxy", "Block" };
        static readonly string[] ListNames = { "Напрямую", "Через сервер", "Блокировать" };
        static readonly Dictionary<string, string> OrdName = new Dictionary<string, string> { { "block", "Блокировать" }, { "direct", "Напрямую" }, { "proxy", "Через сервер" } };
        StackPanel PfList; TextBox[] EdLists; TextBox LogQ; Button LogPauseBtn;
        string edId, edSnap, edRem0 = "", edLoc0 = ""; Dictionary<string, object> edP; List<string> edOrd = new List<string> { "block", "proxy", "direct" }; bool logPause;

        void WireRoutes()
        {
            PfList = F<StackPanel>("PfList"); LogQ = F<TextBox>("LogQ"); LogPauseBtn = F<Button>("LogPauseBtn");
            EdLists = new[] { F<TextBox>("AdvDirSites"), F<TextBox>("AdvDirIp"), F<TextBox>("AdvPrxSites"), F<TextBox>("AdvPrxIp"), F<TextBox>("AdvBlkSites"), F<TextBox>("AdvBlkIp") };
            F<Border>("AdvHead").MouseLeftButtonUp += (s, e) => AdvOpen(F<FrameworkElement>("AdvBody").Visibility != Visibility.Visible);
            F<Button>("AdvNewBtn").Click += (s, e) => EdNew();
            F<Button>("AdvSave").Click += (s, e) => EdSave();
            F<Button>("AdvCopy").Click += (s, e) => EdCopy();
            F<Button>("AdvDel").Click += (s, e) => EdDel();
            F<Button>("GeoNowBtn").Click += (s, e) => EdGeo();
            F<Button>("ImpGoBtn").Click += (s, e) => ImpGo();
            F<Button>("ImpPasteBtn").Click += (s, e) => { try { if (Clipboard.ContainsText()) F<TextBox>("ImpTxt").Text = Clipboard.GetText().Trim(); else Toast2("В буфере нет текста", true); } catch { Toast2("Не удалось прочитать буфер", true); } };
            // журнал
            LogQ.TextChanged += (s, e) => ShowLog();
            LogPauseBtn.Click += (s, e) => { logPause = !logPause; LogPauseBtn.Content = logPause ? "Продолжить" : "Пауза"; if (!logPause) ShowLog(); };
            F<Button>("CopyLogBtn").Click += (s, e) =>
            {
                var t = LogCopy(LogLv(), LogQ.Text.Trim());     // с вырезанными ссылками, ключами, адресами
                if (t == "") { Toast2("Журнал пуст", true); return; }
                CopyTo(t, "Скопировано");
            };
            F<Button>("ShareLogBtn").Click += (s, e) =>
            {
                try { LogShare(LogLv(), LogQ.Text.Trim()); Toast2("Сохранено в Загрузки"); } catch (Exception x) { Toast2("Не удалось сохранить: " + x.Message, true); }
            };
            var lv = F<CheckBox>("OptLogv");
            lv.Click += (s, e) => { LogvSet(lv.IsChecked == true); Toast2(LogvOn() ? "Подробный журнал включён на час" : "Подробный журнал выключен"); LogvHint(); };
        }
        void CopyTo(string text, string ok)
        {
            for (int i = 0; i < 2; i++) { try { Clipboard.SetText(text); Toast2(ok); return; } catch { Thread.Sleep(80); } }
            Toast2("Не удалось скопировать", true);
        }

        List<object> MyList() { var l = Routing.AsList(Routing.Get(Route(), "my")); return l == null ? new List<object>() : l.Cast<object>().ToList(); }
        static int ListCount(Dictionary<string, object> p)
        {
            int n = 0; foreach (var k in ListKeys) foreach (var t in new[] { "Sites", "Ip" }) { var l = Routing.AsList(Routing.Get(p, k + t)); if (l != null) n += l.Count; }
            return n;
        }
        static string ListText2(Dictionary<string, object> p, string key)
        {
            var l = Routing.AsList(Routing.Get(p, key)); return l == null ? "" : string.Join("\r\n", l.Cast<object>().Select(x => Convert.ToString(x)));
        }
        static List<object> LinesFrom(string text)
        {
            return text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).Where(x => x != "").Cast<object>().ToList();
        }
        static string Plural(int n) { return n % 10 == 1 && n % 100 != 11 ? "правило" : n % 10 >= 2 && n % 10 <= 4 && (n % 100 < 10 || n % 100 >= 20) ? "правила" : "правил"; }

        void DrawRoutes() { DrawProfiles(); if (F<FrameworkElement>("AdvBody").Visibility == Visibility.Visible) DrawAdv(false); }
        void DrawProfiles()
        {
            if (PfList == null) return;
            var cur = RouteCur(); PfList.Children.Clear();
            foreach (var c in BinCards) PfList.Children.Add(PfCard(c[0], c[1], c[2], cur == c[0]));
            foreach (var x in MyList())
            {
                var d = x as Dictionary<string, object>; if (d == null) continue; var id = Routing.Str(d, "id"); int n = ListCount(d);
                PfList.Children.Add(PfCard(id, Routing.Str(d, "Name", "Профиль"), "Свой профиль · " + n + " " + Plural(n), cur == id));
            }
        }
        Border PfCard(string id, string name, string hint, bool sel)
        {
            var dot = new Grid { Width = 20, Height = 20, Margin = new Thickness(0, 0, 14, 0), VerticalAlignment = VerticalAlignment.Center };
            dot.Children.Add(new System.Windows.Shapes.Ellipse { Stroke = sel ? Ui.Acc : Ui.Key("O55"), StrokeThickness = 2 });
            if (sel) dot.Children.Add(new System.Windows.Shapes.Ellipse { Width = 10, Height = 10, Fill = Ui.Acc });
            var tx = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            tx.Children.Add(new TextBlock { Text = name, FontWeight = FontWeights.SemiBold, FontSize = 13.5, TextWrapping = TextWrapping.Wrap });
            tx.Children.Add(new TextBlock { Text = hint, Foreground = Ui.Mut, FontSize = 12, TextWrapping = TextWrapping.Wrap, LineHeight = 16, Margin = new Thickness(0, 2, 0, 0) });
            var g = new Grid(); g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); g.ColumnDefinitions.Add(new ColumnDefinition());
            Grid.SetColumn(tx, 1); g.Children.Add(dot); g.Children.Add(tx);
            var b = new Border { Child = g, MinHeight = 52, Padding = new Thickness(14, 9, 14, 10), CornerRadius = new CornerRadius(12), Margin = new Thickness(0, 0, 0, 8), Cursor = Cursors.Hand,
                BorderThickness = new Thickness(1.5), BorderBrush = sel ? Ui.Key("Selb") : Ui.Key("Line"), Background = sel ? Ui.Key("Tint") : Ui.Key("Gl") };
            b.MouseLeftButtonUp += (s, e) => PfPick(id);
            return b;
        }
        void PfPick(string id)
        {
            if (id == RouteCur()) return;
            var r = new Dictionary<string, object>(Route()); r["cur"] = id; var err = SetRoute(r);
            if (err != null) { Toast2(err, true); return; }
            Toast2(on ? "Профиль выбран, подключение обновляется" : "Профиль выбран");
        }

        void AdvOpen(bool open)
        {
            F<FrameworkElement>("AdvBody").Visibility = open ? Visibility.Visible : Visibility.Collapsed;
            ((RotateTransform)F<TextBlock>("AdvChev").RenderTransform).Angle = open ? 90 : 0;
            if (open) DrawAdv(true);
        }
        void DrawAdv(bool force)
        {
            var cur = RouteCur(); var my = Routing.Builtin(cur) ? null : MyProfile(cur);
            F<FrameworkElement>("AdvView").Visibility = my == null ? Visibility.Visible : Visibility.Collapsed;
            F<FrameworkElement>("AdvEditor").Visibility = my == null ? Visibility.Collapsed : Visibility.Visible;
            if (my == null) { edId = null; F<TextBlock>("AdvSum").Text = Summary(BaseOf(cur)); }
            else if (force || edId != cur) EdLoad(my);
        }
        // основа встроенного профиля: профиль подписки (у «Заблокированного» — GlobalProxy false), без него — как в 1.1.20
        Dictionary<string, object> BaseOf(string cur)
        {
            if (cur == "all") return new Dictionary<string, object> { { "GlobalProxy", "true" } };
            var sr = SubRoute(); var p = sr != null ? (Dictionary<string, object>)Routing.Copy(sr) : Routing.Blocked();
            p.Remove("Name"); p.Remove("id"); if (cur == "blocked") p["GlobalProxy"] = "false";
            return p;
        }
        static string Short(object l)
        {
            var a = Routing.AsList(l); if (a == null || a.Count == 0) return "";
            var s = string.Join(", ", a.Cast<object>().Take(6).Select(x => Convert.ToString(x)));
            return a.Count > 6 ? s + " … ещё " + (a.Count - 6) : s;
        }
        string Summary(Dictionary<string, object> p)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < 3; i++)
            {
                var a = Short(Routing.Get(p, ListKeys[i] + "Sites")); var b = Short(Routing.Get(p, ListKeys[i] + "Ip")); if (a == "" && b == "") continue;
                if (sb.Length > 0) sb.Append("\n\n"); sb.Append(ListNames[i]); if (a != "") sb.Append("\nСайты: " + a); if (b != "") sb.Append("\nIP: " + b);
            }
            if (sb.Length == 0) sb.Append("Списков нет.");
            sb.Append("\n\nОстальное: " + (Routing.Str(p, "GlobalProxy", "false").ToLowerInvariant() == "true" ? "через сервер" : "напрямую"));
            return sb.ToString();
        }
        static string DnsTxt(Dictionary<string, object> p, string w)
        {
            var d = Routing.Str(p, w + "DNSDomain"); var ip = Routing.Str(p, w + "DNSIP"); var ty = Routing.Str(p, w + "DNSType").ToUpperInvariant();
            return ty == "DOH" ? d : ty == "DOU" ? ip : ip != "" ? ip : d;
        }
        static void SetDns(Dictionary<string, object> q, string w, string v, string v0)
        {
            v = v.Trim(); if (v == v0.Trim()) return;
            foreach (var s in new[] { "Type", "Domain", "IP" }) q.Remove(w + "DNS" + s);
            if (v == "") return;
            if (v.ToLowerInvariant().StartsWith("https://", StringComparison.Ordinal)) { q[w + "DNSType"] = "DoH"; q[w + "DNSDomain"] = v; } else { q[w + "DNSType"] = "DoU"; q[w + "DNSIP"] = v; }
        }
        string EdState()
        {
            return string.Join("\u0001", new[] { F<TextBox>("AdvName").Text }.Concat(EdLists.Select(x => x.Text)).Concat(new[] { F<RadioButton>("GpProxy").IsChecked == true ? "1" : "0", F<TextBox>("AdvDnsRem").Text,
                F<TextBox>("AdvDnsLoc").Text, string.Join("-", edOrd), F<TextBox>("AdvGeoIp").Text, F<TextBox>("AdvGeoSite").Text }));
        }
        bool EdDirty() { return edId != null && EdState() != edSnap; }
        void EdLoad(Dictionary<string, object> p)
        {
            edId = Routing.Str(p, "id"); edP = p; F<TextBox>("AdvName").Text = Routing.Str(p, "Name");
            for (int i = 0; i < 3; i++) { EdLists[i * 2].Text = ListText2(p, ListKeys[i] + "Sites"); EdLists[i * 2 + 1].Text = ListText2(p, ListKeys[i] + "Ip"); }
            bool gp = Routing.Str(p, "GlobalProxy", "false").ToLowerInvariant() == "true"; F<RadioButton>("GpProxy").IsChecked = gp; F<RadioButton>("GpDirect").IsChecked = !gp;
            edRem0 = DnsTxt(p, "Remote"); edLoc0 = DnsTxt(p, "Domestic"); F<TextBox>("AdvDnsRem").Text = edRem0; F<TextBox>("AdvDnsLoc").Text = edLoc0;
            edOrd = Routing.Order(p).Split('-').ToList(); DrawOrd();
            F<TextBox>("AdvGeoIp").Text = Routing.Str(p, "Geoipurl"); F<TextBox>("AdvGeoSite").Text = Routing.Str(p, "Geositeurl");
            GeoLineUpd(); edSnap = EdState();
        }
        void DrawOrd()
        {
            var host = F<StackPanel>("OrdList"); host.Children.Clear();
            for (int i = 0; i < edOrd.Count; i++)
            {
                int k = i; var g = new Grid { MinHeight = 44 };
                g.ColumnDefinitions.Add(new ColumnDefinition()); g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                g.Children.Add(new TextBlock { Text = (i + 1) + ". " + OrdName[edOrd[i]], VerticalAlignment = VerticalAlignment.Center, FontSize = 13.5 });
                var up = new Button { Style = (Style)W.FindResource("Ico40"), Content = "\uE70E", ToolTip = "Выше", IsEnabled = i > 0 }; Grid.SetColumn(up, 1);
                var dn = new Button { Style = (Style)W.FindResource("Ico40"), Content = "\uE70D", ToolTip = "Ниже", IsEnabled = i < edOrd.Count - 1 }; Grid.SetColumn(dn, 2);
                up.Click += (s, e) => { var t = edOrd[k]; edOrd[k] = edOrd[k - 1]; edOrd[k - 1] = t; DrawOrd(); };
                dn.Click += (s, e) => { var t = edOrd[k]; edOrd[k] = edOrd[k + 1]; edOrd[k + 1] = t; DrawOrd(); };
                g.Children.Add(up); g.Children.Add(dn);
                host.Children.Add(new Border { BorderBrush = Ui.Key("Line"), BorderThickness = new Thickness(0, i == 0 ? 0 : 1, 0, 0), Child = g });
            }
        }
        void GeoLineUpd()
        {
            bool own; long t = GeoInfo(out own);
            F<TextBlock>("GeoLine").Text = t > 0 ? "Базы обновлены " + new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMilliseconds(t).ToLocalTime().ToString("d MMMM, HH:mm", new System.Globalization.CultureInfo("ru-RU")) : "Базы: встроенные";
        }
        Dictionary<string, object> EdBuild()
        {
            var q = new Dictionary<string, object>(edP);
            var nm = F<TextBox>("AdvName").Text.Trim(); if (nm.Length > 40) nm = nm.Substring(0, 40); q["Name"] = nm == "" ? "Мой профиль" : nm;
            q["GlobalProxy"] = F<RadioButton>("GpProxy").IsChecked == true ? "true" : "false";
            var o = string.Join("-", edOrd); if (q.ContainsKey("RouteOrder") || o != Routing.DefOrder) q["RouteOrder"] = o;
            for (int i = 0; i < 6; i++)
            {
                var key = ListKeys[i / 2] + (i % 2 == 0 ? "Sites" : "Ip"); var v = LinesFrom(EdLists[i].Text);
                if (v.Count > 0 || q.ContainsKey(key)) q[key] = v;
            }
            SetDns(q, "Remote", F<TextBox>("AdvDnsRem").Text, edRem0); SetDns(q, "Domestic", F<TextBox>("AdvDnsLoc").Text, edLoc0);
            foreach (var kv in new[] { new[] { "AdvGeoIp", "Geoipurl" }, new[] { "AdvGeoSite", "Geositeurl" } }) { var v = F<TextBox>(kv[0]).Text.Trim(); if (v != "") q[kv[1]] = v; else q.Remove(kv[1]); }
            q["id"] = edId; return q;
        }
        // непонятные строки списков: «Через сервер · Сайты, строка 3» (они пропускаются)
        string BadLines()
        {
            var bad = new List<string>();
            for (int i = 0; i < 6; i++)
            {
                var dom = new List<string>(); var ip = new List<string>(); var nb = new List<int>(); Routing.Split(EdLists[i].Text, dom, ip, nb);
                foreach (var n in nb.Take(3)) bad.Add(ListNames[i / 2] + " · " + (i % 2 == 0 ? "Сайты" : "IP") + ", строка " + n);
            }
            return bad.Count == 0 ? "" : string.Join("; ", bad.Take(3));
        }
        void EdNew()
        {
            var cur = RouteCur(); var b = BaseOf(cur); var my = MyList();
            const string A = "abcdefghijklmnopqrstuvwxyz0123456789"; var rnd = new Random(); string id;
            do { id = ""; for (int i = 0; i < 8; i++) id += A[rnd.Next(A.Length)]; } while (my.Any(x => Routing.Str(x, "id") == id));
            string nm = "Мой профиль"; int k = 2; while (my.Any(x => Routing.Str(x, "Name") == nm)) nm = "Мой профиль " + k++;
            b["id"] = id; b["Name"] = nm; my.Add(b);
            var r = new Dictionary<string, object> { { "cur", id }, { "my", my } }; var err = SetRoute(r);
            if (err != null) { Toast2(err, true); return; }
            edId = null; DrawProfiles(); DrawAdv(true); Toast2("Создан профиль «" + nm + "»");
        }
        void EdSave()
        {
            if (edId == null) return;
            var q = EdBuild();
            foreach (var k in new[] { "Geoipurl", "Geositeurl" }) { var u = Routing.Str(q, k); if (u != "" && !u.ToLowerInvariant().StartsWith("https://", StringComparison.Ordinal)) { Toast2("Адрес баз должен начинаться с https://", true); return; } }
            var bad = BadLines(); var id = edId;
            var my = MyList().Select(x => Routing.Eq(Routing.Get(x as Dictionary<string, object>, "id"), id) ? (object)q : x).ToList();
            var r = new Dictionary<string, object> { { "cur", RouteCur() }, { "my", my } }; var err = SetRoute(r);
            if (err != null) { Toast2(err, true); return; }
            edId = null; DrawProfiles(); DrawAdv(true);
            if (bad != "") Toast2("Сохранено. Не понято и пропущено: " + bad, true); else Toast2(on ? "Сохранено, подключение обновляется" : "Сохранено");
        }
        void EdCopy()
        {
            if (edId == null) return;
            if (EdDirty()) { Toast2("Сначала сохраните изменения", true); return; }
            var link = RouteExport(edId); if (link == null) { Toast2("Не удалось получить ссылку", true); return; }
            CopyTo(link, "Ссылка скопирована");
        }
        void EdDel()
        {
            if (edId == null) return;
            var p = MyProfile(edId); if (p == null) return; var id = edId;
            if (MessageBox.Show(W, "Удалить профиль «" + Routing.Str(p, "Name", "Профиль") + "»?", "Niiiiii Connect", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
            var r = new Dictionary<string, object> { { "cur", "sub" }, { "my", MyList().Where(x => !Routing.Eq(Routing.Get(x as Dictionary<string, object>, "id"), id)).ToList() } }; var err = SetRoute(r);
            if (err != null) { Toast2(err, true); return; }
            edId = null; DrawProfiles(); DrawAdv(true); Toast2("Профиль удалён");
        }
        async void EdGeo()
        {
            if (edId == null) return;
            if (EdDirty()) { Toast2("Сначала сохраните изменения", true); return; }
            bool own; GeoInfo(out own); if (!own) { Toast2("Впишите адреса баз и сохраните профиль", true); return; }
            Toast2("Загрузка баз…"); var e = await GeoNow();
            if (e != null) Toast2(e, true); else { GeoLineUpd(); Toast2("Базы обновлены"); }
        }
        void ImpGo()
        {
            var box = F<TextBox>("ImpTxt"); var t = box.Text.Trim();
            if (t == "") { Toast2("Вставьте ссылку или JSON", true); return; }
            string err; var p = RouteImport(t, out err); if (p == null) { Toast2(err ?? "Не похоже на профиль маршрутизации", true); return; }
            var my = MyList(); string nm = Routing.Str(p, "Name", "Профиль"), id = null;
            var ex = my.FirstOrDefault(x => Routing.Str(x, "Name") == nm);
            if (ex != null)
            {
                if (MessageBox.Show(W, "Профиль «" + nm + "» уже есть. Заменить?", "Niiiiii Connect", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
                id = Routing.Str(ex, "id"); p["id"] = id; my = my.Select(x => Routing.Str(x, "id") == id ? (object)p : x).ToList();
            }
            else
            {
                const string A = "abcdefghijklmnopqrstuvwxyz0123456789"; var rnd = new Random();
                do { id = ""; for (int i = 0; i < 8; i++) id += A[rnd.Next(A.Length)]; } while (my.Any(x => Routing.Str(x, "id") == id));
                p["id"] = id; my.Add(p);
            }
            var r = new Dictionary<string, object> { { "cur", id }, { "my", my } }; var e2 = SetRoute(r);
            if (e2 != null) { Toast2(e2, true); return; }
            box.Text = ""; edId = null; DrawProfiles(); DrawAdv(true); Toast2(ex != null ? "Профиль заменён" : "Профиль добавлен");
        }

        // «Подробно на час»: подпись выключателя и сколько осталось
        void LogvHint()
        {
            var c = F<CheckBox>("OptLogv"); bool v = LogvOn(); c.IsChecked = v;
            c.Tag = v ? "Включено, ещё " + Math.Max(1, (int)Math.Ceiling((Long("logv") - Store.Now()) / 60000.0)) + " мин" : "Ядро записывает больше событий. Через час выключится автоматически.";
        }

        // ---------- «Подробно на час»: logv в settings.json — конец (мс), 0 — выключен ----------
        long Long(string k) { long v; return long.TryParse(Str(S, k).Trim(), out v) ? v : 0; }
        /// <summary>подробный журнал включён и не истёк</summary>
        public bool LogvOn() { return Long("logv") > Store.Now(); }
        /// <summary>конец подробного журнала, мс с 1970 (0 — выключен)</summary>
        public long LogvEnd() { return LogvOn() ? Long("logv") : 0; }
        /// <summary>включить на час (ядро debug и журнал соединений access.log) или выключить; при подключении ядро перезапускается (перерыв около секунды)</summary>
        public void LogvSet(bool v)
        {
            S["logv"] = v ? Store.Now() + 3600 * 1000L : 0L; SaveSettings();
            Note("подробный журнал " + (v ? "включён на час" : "выключен") + (on ? ", ядро перезапускается" : ""), "w");
            ApplySoon();
        }
        // уровень ядра: debug в подробном режиме, иначе warning (заданный в 1.1.x «log» сохраняется, пока не сброшен)
        string CoreLevel() { if (LogvOn()) return "debug"; var v = Txt("log", "warning"); return v == "error" || v == "info" || v == "debug" ? v : "warning"; }

        // ---------- маршруты (1.2.0): route {cur, my} в settings.json; mode пишется дальше для отката на 1.1.x ----------
        /// <summary>выбранный набор: cur (sub, blocked, all или id своего профиля) и my (свои профили)</summary>
        public Dictionary<string, object> Route() { var r = S.ContainsKey("route") ? S["route"] as Dictionary<string, object> : null; return r ?? Store.DefRoute(); }
        public string RouteCur() { var c = Routing.Str(Route(), "cur"); return c == "" ? "sub" : c; }
        /// <summary>свой профиль по id или null</summary>
        public Dictionary<string, object> MyProfile(string id)
        {
            var l = Routing.AsList(Routing.Get(Route(), "my")); if (l == null) return null;
            foreach (var x in l) { var d = x as Dictionary<string, object>; if (d != null && Routing.Eq(Routing.Get(d, "id"), id)) return d; }
            return null;
        }
        // перенос при первом запуске 1.2.0: mode и «Расширенные» (ds, dnsRemote, dnsLocal) -> route; заданные DNS и domainStrategy — в свой профиль «Мои настройки»
        void RouteInit()
        {
            if (Long("logv") > 0 && !LogvOn()) { S["logv"] = 0L; SaveSettings(); }       // истёк, пока программа была закрыта
            if (S.ContainsKey("route") && S["route"] is Dictionary<string, object>) return;
            var inp = new Dictionary<string, object> { { "mode", Txt("mode", "sub") }, { "ds", Str(S, "ds") }, { "dnsRemote", Str(S, "dnsRemote") }, { "dnsLocal", Str(S, "dnsLocal") }, { "sub", SubRoute() } };
            S["route"] = Routing.Migrate(inp); SaveSettings();
            Note("маршруты 1.2.0: " + (RouteCur() == "mine" ? "свои DNS и порядок разрешения имён перенесены в профиль «Мои настройки»" : "выбран встроенный профиль " + RouteCur()), "w");
        }
        // старые переключатели (до нового экрана): sub/split/global -> встроенный профиль
        void CurFromMode(string mode)
        {
            var r = new Dictionary<string, object>(Route()); r["cur"] = mode == "split" ? "blocked" : mode == "global" ? "all" : "sub"; S["route"] = r;
        }
        /// <summary>сохранить route с экрана: свои профили проверяются как импорт (до 20); null — сохранено (при подключении — переподключение), иначе текст ошибки</summary>
        public string SetRoute(Dictionary<string, object> route)
        {
            string err; var r = Routing.Check(route, out err); if (r == null) return err;
            S["route"] = r; var c = (string)r["cur"];
            S["mode"] = c == "blocked" ? "split" : c == "all" ? "global" : "sub";      // для отката на 1.1.x
            SaveSettings(); Note("маршруты: " + c); loading = true; foreach (var a in reloadUi) a(); loading = false; ShowModeHint(); ApplySoon();
            return null;
        }
        /// <summary>импорт профиля (ссылка incy://, happ://, base64 или JSON): профиль без id или null и err — текст для человека</summary>
        public Dictionary<string, object> RouteImport(string text, out string err)
        {
            string code; var p = Routing.Import(text, out code); err = code == null ? null : Routing.Err(code); return p;
        }
        /// <summary>«Скопировать ссылку» своего профиля: incy://routing/add/…; null — нет такого</summary>
        public string RouteExport(string id) { var p = MyProfile(id); return p != null ? Routing.Export(p) : null; }
        /// <summary>профиль маршрутизации первой подписки, где он есть (основа для «Изменить» у встроенных), или null</summary>
        public Dictionary<string, object> SubRoute()
        {
            var raw = St.Subs.Where(x => !string.IsNullOrEmpty(x.Routing)).Select(x => x.Routing).FirstOrDefault(); if (raw == null) return null;
            string e; return Routing.Import(raw, out e);
        }
        /// <summary>профиль, по которому сейчас идут правила выбранного сервера (из него — адреса баз)</summary>
        public Dictionary<string, object> CurProfile()
        {
            var l = Selected(); var sv = l != null ? St.Srvs.FirstOrDefault(x => x.Key == l.Key) : St.Srvs.FirstOrDefault();
            return St.CurProf(sv, Route());
        }
        /// <summary>базы списков для экрана: own — у профиля свои адреса баз; ответ — когда скачаны (мс, 0 — встроенные или ещё нет)</summary>
        public long GeoInfo(out bool own) { return St.GeoTime(CurProfile(), out own); }
        /// <summary>«Обновить сейчас»: скачать базы выбранного профиля (через подключение, если оно есть); null — успех или у профиля нет баз, иначе текст ошибки</summary>
        public async Task<string> GeoNow()
        {
            var pr = CurProfile(); IWebProxy px = on ? new WebProxy("127.0.0.1", curHttp) : null; bool got = false;
            var e = await Task.Run(() => St.FetchGeo(pr, px, true, out got));
            Note(e != null ? "базы списков: " + e : got ? "базы списков обновлены" : "у профиля нет своих баз", e != null ? "e" : "i");
            if (e == null && got) ApplySoon();
            return e;
        }

        // ---------- настройки, состояние, автозапуск ----------
        void LoadSettings() { try { S = J.Deserialize<Dictionary<string, object>>(System.IO.File.ReadAllText(SetF)) ?? S; } catch { } }
        void SaveSettings() { if (!shot) Save(SetF, S); }
        bool Flag(string k, bool d) { object v; return S.TryGetValue(k, out v) && v is bool ? (bool)v : d; }
        string Txt(string k, string d) { var v = Str(S, k).Trim(); return v == "" ? d : v; }
        int Int(string k, int d) { int v; return int.TryParse(Str(S, k).Trim(), out v) ? v : d; }
        const string DefBypass = "<local>;localhost;127.*;10.*;172.16.*;192.168.*";
        string Bypass() { return Txt("bypass", DefBypass); }
        int curHttp = 10871, curSocks = 10870, apiPort = 10872;
        Opt MakeOpt()
        {
            var o = new Opt { Socks = Int("socks", 10870), Http = Int("http", 10871), Lan = Flag("lan", false), Sniff = Flag("sniff", true), Mux = Flag("mux", false), MuxN = Int("muxN", 8),
                Frag = Flag("frag", false), Mode = Txt("mode", "sub"), Ds = Txt("ds", "sub"), DnsRemote = Str(S, "dnsRemote"), DnsLocal = Str(S, "dnsLocal"),
                FragLen = Txt("fragLen", "100-200"), FragInt = Txt("fragInt", "10-20"), Log = CoreLevel(), LogFile = P("xray.log"),
                Access = LogvOn() ? P("access.log") : "none", Route = Route() };
            o.Api = 10872; while (o.Api == o.Socks || o.Api == o.Http) o.Api++;
            o.Tun = Tun && Admin;
            if (Flag("games", true)) o.Games = GameDirs();
            return o;
        }
        // расширенные настройки: переключатели, поля (сохраняются при уходе из поля или Enter) и сегменты; при работающем режиме — переподключение
        static readonly string[] AdvKeys = { "socks", "http", "lan", "sniff", "ds", "dnsRemote", "dnsLocal", "frag", "fragLen", "fragInt", "mux", "muxN", "bypass", "subHours", "substart", "hwid", "ua", "insecure", "log" };
        readonly List<Action> reloadUi = new List<Action>();
        void BindAdvanced()
        {
            Func<string, bool> port = v => { int p; return int.TryParse(v, out p) && p >= 1025 && p <= 65535; };
            Func<string, bool> range = v => Regex.IsMatch(v, @"^\d{1,4}(-\d{1,4})?$");
            Func<string, bool> num = v => { int n; return int.TryParse(v, out n) && n >= 0 && n <= 1024; };
            Sw("OptLan", "lan", false, true); Sw("OptSniff", "sniff", true, true); Sw("OptFrag", "frag", false, true); Sw("OptMux", "mux", false, true);
            Sw("OptSubStart", "substart", true, false); Sw("OptInsecure", "insecure", false, false);
            Tx("SetSocks", "socks", port, true); Tx("SetHttp", "http", port, true); 
            Tx("SetFragLen", "fragLen", range, true); Tx("SetFragInt", "fragInt", range, true); Tx("SetMuxN", "muxN", v => num(v) && v != "0", true);
            Tx("SetBypass", "bypass", v => v.Length < 2000, true); Tx("SetSubHours", "subHours", num, false); Tx("SetUa", "ua", v => v.Length < 300, false);
            Seg("hwid", new[] { "HwIncy", "HwOwn", "HwOff" }, new[] { "incy", "own", "off" }, "incy", false);
            Seg("logLv", new[] { "LogErr", "LogWarn", "LogInfo", "LogDebug" }, new[] { "e", "w", "i", "d" }, "i", false);     // 1.2.0: что показывать в журнале (ядро — warning, «Подробно на час» — debug)
            Seg("mode", new[] { "ModeSub", "ModeSplit", "ModeGlobal" }, new[] { "sub", "split", "global" }, "sub", true);
            F<Button>("ResetBtn").Click += (s, e) =>
            {
                foreach (var k in AdvKeys) S.Remove(k); SaveSettings(); loading = true; foreach (var a in reloadUi) a(); loading = false;
                Note("параметры подключения сброшены"); Toast2("Параметры подключения сброшены"); ApplySoon();
            };
            ShowList(); ShowModeHint();
        }
        void Sw(string name, string key, bool def, bool restart)
        {
            var c = F<CheckBox>(name); Action load = () => c.IsChecked = Flag(key, def); load(); reloadUi.Add(load);
            c.Click += (s, e) => { S[key] = c.IsChecked == true; SaveSettings(); if (key == "lan" && c.IsChecked == true) Note("доступ из сети: Windows может спросить разрешение для xray.exe"); if (restart) ApplySoon(); };
        }
        void Tx(string name, string key, Func<string, bool> ok, bool restart)
        {
            var t = F<TextBox>(name); Action load = () => t.Text = Str(S, key); load(); reloadUi.Add(load);
            Action commit = () =>
            {
                var v = t.Text.Trim(); if (v == Str(S, key).Trim()) return;
                if (v != "" && !ok(v)) { Note("неверное значение «" + v + "» — оставлено прежнее"); t.Text = Str(S, key); t.BorderBrush = Ui.Bad; return; }
                if ((key == "socks" || key == "http") && v != "" && v == Txt(key == "socks" ? "http" : "socks", key == "socks" ? "10871" : "10870")) { Note("порты SOCKS и HTTP должны отличаться"); t.Text = Str(S, key); return; }
                S[key] = v; SaveSettings(); Note("настройка " + key + ": " + (v == "" ? "по умолчанию" : v)); if (restart) ApplySoon();
            };
            t.LostKeyboardFocus += (s, e) => commit();
            t.KeyDown += (s, e) => { if (e.Key == Key.Enter) { commit(); Keyboard.ClearFocus(); } };
        }
        void Seg(string key, string[] names, string[] vals, string def, bool restart)
        {
            Action load = () => { var v = key == "mode" && !Routing.Builtin(RouteCur()) ? "" : Txt(key, def); for (int i = 0; i < names.Length; i++) F<RadioButton>(names[i]).IsChecked = vals[i] == v; };     // свой профиль — ни один не выбран
            load(); reloadUi.Add(load);
            for (int i = 0; i < names.Length; i++)
            {
                var val = vals[i];
                F<RadioButton>(names[i]).Checked += (s, e) =>
                {
                    if (loading || Txt(key, def) == val && (key != "mode" || Routing.Builtin(RouteCur()))) return;
                    S[key] = val; if (key == "mode") CurFromMode(val);      // 1.2.0: до нового экрана «Маршруты» переключатели выбирают встроенный профиль
                    SaveSettings(); Note("настройка " + key + ": " + val); if (key == "mode") ShowModeHint(); if (key == "logLv") ShowLog(); if (restart) ApplySoon();
                };
            }
        }
        void SaveState(Dictionary<string, object> prev, bool dc)
        {
            var d = new Dictionary<string, object>(prev); d["pid"] = xr != null ? xr.Id : 0; d["discord"] = dc; Save(StateF, d);
        }
        Dictionary<string, object> LoadState() { try { return J.Deserialize<Dictionary<string, object>>(System.IO.File.ReadAllText(StateF)); } catch { return null; } }
        void Save(string f, Dictionary<string, object> d) { var t = f + ".new"; System.IO.File.WriteAllText(t, J.Serialize(d), Encoding.UTF8); System.IO.File.Copy(t, f, true); System.IO.File.Delete(t); }
        static string Str(Dictionary<string, object> d, string k) { object v; return d != null && d.TryGetValue(k, out v) && v != null ? Convert.ToString(v) : ""; }
        const string RunK = @"Software\Microsoft\Windows\CurrentVersion\Run";
        // автозапуск: значение NiiiiiiConnect (старое NiiiiiiGame — от прежнего имени программы, переносится)
        static string Exe { get { return Process.GetCurrentProcess().MainModule.FileName; } }
        bool StartupOn() { using (var k = Registry.CurrentUser.OpenSubKey(RunK)) return k != null && (k.GetValue("NiiiiiiConnect") != null || k.GetValue("NiiiiiiGame") != null); }
        void SetStartup(bool v)
        {
            using (var k = Registry.CurrentUser.OpenSubKey(RunK, true))
            {
                if (k.GetValue("NiiiiiiGame") != null) k.DeleteValue("NiiiiiiGame");
                if (v) k.SetValue("NiiiiiiConnect", "\"" + Exe + "\" --autostart"); else if (k.GetValue("NiiiiiiConnect") != null) k.DeleteValue("NiiiiiiConnect");
            }
        }
        static string Run(string exe, string args, int ms, string asset = null)
        {
            try
            {
                var si = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8 };
                if (asset != null) si.EnvironmentVariables["XRAY_LOCATION_ASSET"] = asset;
                var p = Process.Start(si);
                var o = p.StandardOutput.ReadToEndAsync(); var e = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(ms)) { try { p.Kill(); } catch { } return null; }
                return o.Result + e.Result;
            }
            catch (Exception x) { return x.Message; }
        }

        // ---------- снимки окна для проверки вида: --shot файл.png [--tab N] [--demo] ; значок: --icon файл.ico ----------
        // --shot файл.png [--tab N] [--demo] [--incy] [--sheet] [--max] [--wheel N] — снимок без показа; --look файл.png — то же, но окно на экране (виден акрил)
        // экраны: 0 главный, 1 серверы, 2 подписки, 3 маршруты, 4 настройки, 5 подключение, 6 журнал, 7 программы (--apps — примеры)
        async Task Shot()
        {
            string path = Args[Array.IndexOf(Args, look ? "--look" : "--shot") + 1]; int ti = Array.IndexOf(Args, "--tab"); int tab = ti >= 0 ? int.Parse(Args[ti + 1]) : 0;
            if (Array.IndexOf(Args, "--busy") >= 0) SetBusy("Подключение…");     // 26.12: снимок «Волны»
            if (Array.IndexOf(Args, "--upd") >= 0) { updVer = "1.1.18"; updSetup = "x"; UpdAsk(); }     // 13.12: снимок полосы обновления
            if (Array.IndexOf(Args, "--cfg") >= 0) { var l0 = Selected() ?? Lines.FirstOrDefault(); var sv0 = l0 == null ? null : St.Srvs.FirstOrDefault(x => x.Key == l0.Key); string g0; if (sv0 != null) System.IO.File.WriteAllText(path + ".json", Store.Json(St.Build(sv0, MakeOpt(), out g0)), new UTF8Encoding(false)); }     // 13.12: конфиг выбранного сервера — для проверки правил
            if (Array.IndexOf(Args, "--delay") >= 0)      // 13.12: проверка реальной задержки на настоящих серверах — путь.txt: имя, мс, сколько шёл замер
            {
                var src = await Task.Run(() => Phys()); var o = MakeOpt(); var sb = new StringBuilder();
                foreach (var l in Lines.ToList())
                {
                    var sv = St.Srvs.FirstOrDefault(x => x.Key == l.Key); var sw = Stopwatch.StartNew();
                    int ms = sv == null ? -1 : await Task.Run(() => RealDelay(sv, o, src));
                    sb.AppendLine(l.Full + "\t" + ms + "\t" + sw.ElapsedMilliseconds + "\t" + (src != null ? "через " + src.Name : "без привязки"));
                }
                System.IO.File.WriteAllText(path + ".txt", sb.ToString(), new UTF8Encoding(false));
            }
            foreach (var l in Lines) { l.Ping = (40 + l.Port % 7 + Lines.IndexOf(l) * 9) + " мс"; l.PingBrush = Ui.Good; }
            ShowLine(Selected());
            if (tab == 7) { RtAppsTab.IsChecked = true; if (Array.IndexOf(Args, "--apps") >= 0) ShowApps(new[] { @"C:\Windows\System32\curl.exe", @"C:\Windows\notepad.exe", Exe }.Select((f, i) => new AppRule { Path = f, Name = AppName(f), Mode = new[] { "proxy", "direct", "block" }[i] }).ToList()); }
            if (tab > 0) Go(new[] { PageMain, PageLines, PageSubs, PageLists, PageSet, PageSet, PageSet, PageLists }[tab]);
            if (tab == 5) SetNetTab.IsChecked = true; if (tab == 6) SetLogTab.IsChecked = true;
            // экраны 1.2.0: --adv раскрывает «Расширенные», --own — со своим учебным профилем (не сохраняется), --scroll N — прокрутка маршрутов вниз на N px,
            // --logdemo — учебные записи журнала, --logq текст — поиск, --logv — «Подробно на час», --pause, --h N — высота окна
            if (Array.IndexOf(Args, "--own") >= 0)
            {
                var my = new Dictionary<string, object> { { "id", "demo1" }, { "Name", "Мой профиль" }, { "GlobalProxy", "false" }, { "DirectSites", new List<object> { "sber.ru", "geosite:category-ru" } },
                    { "ProxySites", new List<object> { "youtube.com", "geosite:openai" } }, { "ProxyIp", new List<object> { "91.108.4.0/22" } }, { "BlockSites", new List<object> { "ads.example.com" } },
                    { "RemoteDNSType", "DoH" }, { "RemoteDNSDomain", "https://1.1.1.1/dns-query" }, { "DomesticDNSType", "DoU" }, { "DomesticDNSIP", "77.88.8.8" }, { "Geoipurl", "https://example.com/geoip.dat" } };
                SetRoute(new Dictionary<string, object> { { "cur", "demo1" }, { "my", new List<object> { my, new Dictionary<string, object> { { "id", "demo2" }, { "Name", "Для игр" }, { "GlobalProxy", "true" } } } } });
            }
            if (Array.IndexOf(Args, "--adv") >= 0 || Array.IndexOf(Args, "--own") >= 0) AdvOpen(true);
            if (Array.IndexOf(Args, "--logdemo") >= 0)
            {
                Note("подключено: Польша", "i"); Note("ядро запущено, порт 10870", "i"); Note("обновление подписки: 3 сервера", "i"); Note("профиль маршрутов: Мой профиль", "w");
                Note("базы списков: не удалось скачать (тайм-аут)", "e"); Note("правила: строка 3 не понята [ссылка]", "w"); Note("проверка конфига: ок", "d");
                LogItems(); ShowLog();
            }
            if (Array.IndexOf(Args, "--logv") >= 0) { LogvSet(true); ShowLog(); }
            if (Array.IndexOf(Args, "--pause") >= 0) { LogPauseBtn.Content = "Продолжить"; logPause = true; }
            int lq = Array.IndexOf(Args, "--logq"); if (lq >= 0) LogQ.Text = Args[lq + 1];
            int hn = Array.IndexOf(Args, "--h"); if (hn >= 0) { W.Height = int.Parse(Args[hn + 1]); W.UpdateLayout(); }
            int scr = Array.IndexOf(Args, "--scroll"); if (scr >= 0) { await Task.Delay(200); W.UpdateLayout(); ((ScrollViewer)F<ScrollViewer>("RtSitesPane")).ScrollToVerticalOffset(int.Parse(Args[scr + 1])); }
            if (Array.IndexOf(Args, "--demo") >= 0)
            {
                discordOn = true; on = true; since = DateTime.Now.AddSeconds(-754); SetOn(); SubText.Text = "00:12:34 · " + (Selected() != null ? Selected().Name : "");
                var rnd = new Random(7); for (int k = 0; k < 60; k++) Push(1.2e6 + 1.6e6 * Math.Abs(Math.Sin(k / 6.0)) + rnd.NextDouble() * 6e5, 6e4 + rnd.NextDouble() * 1.2e5);
                ExitFlag.Source = Ui.Flag("PL"); ExitFlag.Visibility = Visibility.Visible; SpDown.Text = "24.6 Мбит/с"; SpUp.Text = "1.2 Мбит/с"; SpTotal.Text = "312 МБ"; SetExit("Польша · 184 мс");
                if (Array.IndexOf(Args, "--split") >= 0) { ExitSubPre.Text = "Остальное:"; ExitSubText.Text = " Россия"; ExitSub.Visibility = Visibility.Visible; }
            }
            else { SetExit("Россия · 42 мс"); ExitFlag.Source = Ui.Flag("RU"); ExitFlag.Visibility = Visibility.Visible; }
            if (Array.IndexOf(Args, "--tunon") >= 0) { OptTun.IsChecked = true; TunPillUpd(); }
            if (Array.IndexOf(Args, "--phx") >= 0) { on = discordOn = dcPhx = dcWant = true; dcVoice = 2; S.Remove("phxNo"); ShowApps(null); ShowPhx(); }     // 31.12: новый Discord в режиме прокси
            if (Array.IndexOf(Args, "--stale") >= 0) { F<TextBlock>("RestartText").Text = "Telegram, Python открыты до подключения и идут напрямую. Перезапустить?"; F<Border>("RestartBanner").Visibility = Visibility.Visible; }
            if (Array.IndexOf(Args, "--other") >= 0) ShowOthers(new[] { "Happ, WireGuard", "1" });
            int pi = Array.IndexOf(Args, "--plan");     // --plan 0|1|2: обычный, скоро конец, закончилось; --ann — с уведомлением кабинета
            if (pi >= 0) { int pl = int.Parse(Args[pi + 1]); var ex = DateTimeOffset.Now.Date.AddDays(pl == 0 ? 14 : pl == 1 ? 1 : -2); ShowPlan(new Sub { Id = "demo", Expire = new DateTimeOffset(ex).ToUnixTimeSeconds(), Total = 400L << 30, Down = (pl == 0 ? 120L : pl == 1 ? 345L : 400L) << 30, Web = "https://example.test/account?plan", Announce = Array.IndexOf(Args, "--ann") >= 0 ? "Niiiiii VPS переходит на тарифы: у вас «3 устройства», оплачено до 29 декабря. Дальше оплата по тарифу: кабинет → «Тариф» или бот @example_bot" : null }); }
            if (Array.IndexOf(Args, "--incy") >= 0) { IncyBanner.Visibility = Visibility.Visible; PowerBtn.LayoutTransform = new ScaleTransform(.8, .8); IncyText.Text = "Запущен INCY — он перехватывает трафик. Закройте его: значок INCY у часов → Выход."; }
            int cb = Array.IndexOf(Args, "--cab"); if (cb >= 0) ShowCab(Args[cb + 1]);     // 1.3.4: --cab "" — только кнопка, --cab "Сервер не отвечает" — и подсказка
            if (Array.IndexOf(Args, "--sheet") >= 0) OpenSheet(null);
            if (Array.IndexOf(Args, "--snack") >= 0) Toast2("Добавлено серверов: 3");
            if (Array.IndexOf(Args, "--menu") >= 0) ModeMenu(F<Button>("ModePill"));
            if (Array.IndexOf(Args, "--addmenu") >= 0) AddMenu(F<Button>("AddMenuBtn"));
            if (Array.IndexOf(Args, "--appmenu") >= 0) { await Task.Delay(300); AppAddMenu(F<Button>("AppAddBtn")); }
            if (Array.IndexOf(Args, "--max") >= 0) W.WindowState = WindowState.Maximized;
            int wn = Array.IndexOf(Args, "--w"); if (wn >= 0) { W.Width = int.Parse(Args[wn + 1]); W.UpdateLayout(); }       // 13.12: снимок при узком окне
            if (Array.IndexOf(Args, "--longexit") >= 0) { SetExit("Нидерланды · 1234 мс"); ExitSubPre.Text = "Остальное:"; ExitSubText.Text = " Россия"; ExitSub.Visibility = Visibility.Visible; }
            if (Array.IndexOf(Args, "--retheme") >= 0) { await Task.Delay(300); PickTheme(Ui.Light ? "dark" : "light"); }     // T-65: смена темы на ходу
            SD.Rectangle? trayShot = null; var pt0 = SD.Point.Empty;
            if (Array.IndexOf(Args, "--tray") >= 0)
            {   // меню значка у часов, будто щёлкнули правой кнопкой у правого нижнего угла экрана
                MakeTrayMenu(); TrayMenu.StaysOpen = true; TrayToggle.Header = "Подключить"; var sc = WF.Screen.PrimaryScreen.WorkingArea; var pt = new SD.Point(sc.Right - 300, sc.Bottom - 120); pt0 = pt;
                await Task.Delay(400); TrayAt(pt); trayShot = Array.IndexOf(Args, "--full") >= 0 ? WF.Screen.PrimaryScreen.Bounds : new SD.Rectangle(pt.X - 560, pt.Y - 420, 620, 480);
            }
            int wi = Array.IndexOf(Args, "--wheel");
            if (wi >= 0)
            {   // колёсико над списком: проверка плавной прокрутки (тем же путём, что от мыши)
                await Task.Delay(500); var lb = tab == 1 ? LinesList : QuickList;
                var it = (UIElement)lb.ItemContainerGenerator.ContainerFromIndex(1) ?? lb;
                for (int n = int.Parse(Args[wi + 1]); n > 0; n--) { it.RaiseEvent(new MouseWheelEventArgs(Mouse.PrimaryDevice, Environment.TickCount, -120) { RoutedEvent = UIElement.PreviewMouseWheelEvent, Source = it }); await Task.Delay(40); }
            }
            await Task.Delay(look ? 1400 : 500);
            if (look && trayShot != null)
            {
                var r = trayShot.Value; using (var bmp = new SD.Bitmap(r.Width, r.Height)) { using (var g = SD.Graphics.FromImage(bmp)) g.CopyFromScreen(r.X, r.Y, 0, 0, r.Size); using (var g = SD.Graphics.FromImage(bmp)) g.FillEllipse(SD.Brushes.Red, pt0.X - r.X - 4, pt0.Y - r.Y - 4, 8, 8); bmp.Save(path, SD.Imaging.ImageFormat.Png); }
            }
            else if (look && W.WindowState == WindowState.Maximized)
            {
                var m = PresentationSource.FromVisual(W).CompositionTarget.TransformToDevice; var wa = SystemParameters.WorkArea;
                int x = (int)(wa.Left * m.M11), y = (int)(wa.Top * m.M22), w = (int)(wa.Width * m.M11), h = (int)(wa.Height * m.M22);
                using (var bmp = new SD.Bitmap(w, h)) { using (var g = SD.Graphics.FromImage(bmp)) g.CopyFromScreen(x, y, 0, 0, new SD.Size(w, h)); bmp.Save(path, SD.Imaging.ImageFormat.Png); }
            }
            else if (look)
            {   // снимок экрана вокруг окна: виден настоящий фон, тень и меню
                var src = PresentationSource.FromVisual(W); var m = src.CompositionTarget.TransformToDevice;
                int x = (int)((W.Left - 24) * m.M11), y = (int)((W.Top - 24) * m.M22), w = (int)((W.ActualWidth + 48) * m.M11), h = (int)((W.ActualHeight + 48) * m.M22);
                using (var bmp = new SD.Bitmap(w, h)) { using (var g = SD.Graphics.FromImage(bmp)) g.CopyFromScreen(x, y, 0, 0, new SD.Size(w, h)); bmp.Save(path, SD.Imaging.ImageFormat.Png); }
            }
            else { var root = (FrameworkElement)W.Content; Ui.Png(Ui.Render(root, root.ActualWidth, root.ActualHeight, 1.5), path); }
            W.Close();
        }
        public static void Ico(string path)
        {
            var png = new MemoryStream(); var enc = new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(Ui.Render(Ui.Logo(256), 256, 256, 1))); enc.Save(png);
            var b = png.ToArray();
            using (var f = new BinaryWriter(System.IO.File.Create(path)))
            {
                f.Write((short)0); f.Write((short)1); f.Write((short)1);
                f.Write((byte)0); f.Write((byte)0); f.Write((byte)0); f.Write((byte)0); f.Write((short)1); f.Write((short)32); f.Write(b.Length); f.Write(22);
                f.Write(b);
            }
        }
    }
}
