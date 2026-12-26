// 27.12 (T-63): свечение окна, как в кабинете (portal/glow.js): шесть пятен плывут по высокому полю, при прокрутке окно спускается по нему вдвое медленнее содержимого.
// Градиенты WPF дают полосы на тёмных оттенках, поэтому точки считаются здесь: грубая сетка, плавный переход между её узлами и шум меньше одной ступени цвета.
// Рисует, только когда окно открыто и активно: во время игры, в значке и свёрнутым — стоит.
using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace NiiiiiiGame
{
    class Glow
    {
        // центр x, y; размах x, y; период x, y в секундах; размер; цвет; сила — как B в portal/glow.js
        static readonly double[][] B = {
            new[] { .25, .05, .16, .08, 173, 131, .46, 102, 86, 238, .3 }, new[] { .85, .38, .14, .09, 149, 197, .42, 166, 80, 166, .27 }, new[] { .2, .72, .16, .08, 211, 163, .42, 184, 85, 122, .22 },
            new[] { .8, 1.06, .16, .09, 139, 181, .46, 91, 75, 234, .3 }, new[] { .25, 1.4, .15, .08, 227, 157, .42, 150, 82, 205, .27 }, new[] { .8, 1.7, .14, .08, 191, 143, .4, 184, 80, 140, .2 } };
        const int Cell = 16, Max = 400000;
        static readonly int[] Noise = MakeNoise();
        readonly Window win; readonly Image img; readonly FrameworkElement box; readonly DispatcherTimer timer;
        WriteableBitmap bmp; int[] px; double y, to; bool gliding; DateTime last = DateTime.MinValue;

        static int[] MakeNoise()
        {
            var r = new Random(27); var n = new int[1 << 16];
            for (int i = 0; i < n.Length; i++) n[i] = (int)((r.NextDouble() + r.NextDouble()) * 65536) - 32768;      // от −0,5 до 1,5 ступени: половина ступени — округление
            return n;
        }

        public Glow(Window w, FrameworkElement around, Image target)
        {
            win = w; box = around; img = target;
            timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(100) }; timer.Tick += (s, e) => { if (!gliding) Draw(); };
            box.SizeChanged += (s, e) => { Resize(); Draw(); };
            w.Activated += (s, e) => Turn(); w.Deactivated += (s, e) => Turn(); w.IsVisibleChanged += (s, e) => Turn(); w.StateChanged += (s, e) => Turn();
            w.AddHandler(ScrollViewer.ScrollChangedEvent, new ScrollChangedEventHandler((s, e) =>
            {
                var v = e.OriginalSource as ScrollViewer; if (v == null || e.VerticalChange == 0 || v.ActualHeight < box.ActualHeight * .3) return;
                to = v.VerticalOffset; if (!gliding && Moves) { gliding = true; CompositionTarget.Rendering += Glide; }
            }));
        }

        static bool Moves { get { return SystemParameters.ClientAreaAnimation; } }
        void Turn() { timer.IsEnabled = Moves && win.IsActive && win.IsVisible && win.WindowState != WindowState.Minimized; }

        void Glide(object s, EventArgs e)
        {
            var now = DateTime.UtcNow; double ms = (now - last).TotalMilliseconds; if (ms < 15) return;
            y += (to - y) * (1 - Math.Exp(-Math.Min(ms, 50) / 90));
            if (Math.Abs(to - y) < .5 || !win.IsVisible) { y = to; gliding = false; CompositionTarget.Rendering -= Glide; }
            Draw();
        }

        void Resize()
        {
            var m = PresentationSource.FromVisual(win); double d = m != null && m.CompositionTarget != null ? m.CompositionTarget.TransformToDevice.M11 : 1, w = box.ActualWidth * d, h = box.ActualHeight * d;
            if (w < 8 || h < 8) return;
            double k = Math.Min(1, Math.Sqrt(Max / (w * h))); int pw = (int)(w * k), ph = (int)(h * k);
            if (bmp != null && bmp.PixelWidth == pw && bmp.PixelHeight == ph) return;
            bmp = new WriteableBitmap(pw, ph, 96, 96, PixelFormats.Bgr32, null); px = new int[pw * ph]; img.Source = bmp;
        }

        void Draw()
        {
            if (bmp == null) return;
            last = DateTime.UtcNow; int w = bmp.PixelWidth, h = bmp.PixelHeight, gw = w / Cell + 2, gh = h / Cell + 2; double big = Math.Max(w, h), t = (last - new DateTime(1970, 1, 1)).TotalSeconds;
            double shift = y * .5 / Math.Max(box.ActualWidth, box.ActualHeight);
            var g = new double[gw * gh * 3];
            for (int i = 0; i < g.Length; i += 3) { g[i] = 31; g[i + 1] = 30; g[i + 2] = 35; }
            for (int n = 0; n < B.Length; n++)
            {
                var b = B[n]; double cx = b[0] + b[2] * Math.Sin(2 * Math.PI * (t % b[4] / b[4]) + n * 1.9), cy = b[1] + b[3] * Math.Cos(2 * Math.PI * (t % b[5] / b[5]) + n * 1.9);
                var ex = new double[gw]; for (int i = 0; i < gw; i++) { double d = (i * Cell - cx * w) / big / b[6]; ex[i] = Math.Exp(-d * d) * b[10]; }
                for (int j = 0; j < gh; j++)
                {
                    double d = (j * Cell / big + shift - cy + 1) % 2; if (d < 0) d += 2; d = (d - 1) / b[6]; double ey = Math.Exp(-d * d);
                    for (int i = 0, o = j * gw * 3; i < gw; i++, o += 3) { double a = ex[i] * ey; g[o] += (b[7] - g[o]) * a; g[o + 1] += (b[8] - g[o + 1]) * a; g[o + 2] += (b[9] - g[o + 2]) * a; }
                }
            }
            var row = new int[gw * 3];      // строка узлов, цвет × 65536
            for (int v = 0, p = 0; v < h; v++)
            {
                int j = v / Cell, o = j * gw * 3, z = v * 7919 + (v * v & 1023) * 31; double f = (double)(v % Cell) / Cell;
                for (int i = 0; i < row.Length; i++) row[i] = (int)((g[o + i] + (g[o + i + gw * 3] - g[o + i]) * f) * 65536);
                for (int c = 0, q = 0; q < w; c += 3)
                {
                    int r = row[c], gr = row[c + 1], bl = row[c + 2], dr = (row[c + 3] - r) / Cell, dg = (row[c + 4] - gr) / Cell, db = (row[c + 5] - bl) / Cell;
                    for (int k = 0; k < Cell && q < w; k++, q++, r += dr, gr += dg, bl += db)
                    { int e = z + q; px[p++] = (r + Noise[e & 65535] >> 16) << 16 | (gr + Noise[e + 21001 & 65535] >> 16) << 8 | bl + Noise[e + 43019 & 65535] >> 16; }
                }
            }
            bmp.WritePixels(new Int32Rect(0, 0, w, h), px, w * 4, 0);
        }
    }
}
