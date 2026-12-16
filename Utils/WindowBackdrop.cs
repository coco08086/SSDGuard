using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace SSDGuard.Utils;

/// <summary>
/// Keep a single immutable image behind the HUD. Hover invalidations must sample
/// the full window brush, never a transformed cache or a live blur effect.
/// </summary>
public sealed class WindowBackdrop : Border
{
    private readonly DispatcherTimer _refresh = new(DispatcherPriority.Background)
    {
        Interval = TimeSpan.FromMilliseconds(100)
    };
    private BitmapSource? _source;
    private double _radius;

    public WindowBackdrop()
    {
        _refresh.Tick += (_, _) => RefreshBlur();
        SizeChanged += (_, _) => ScheduleBlur();
        Unloaded += (_, _) => _refresh.Stop();
    }

    internal static BitmapSource Load(string path)
    {
        using var stream = File.OpenRead(path);
        var frame = BitmapFrame.Create(stream, BitmapCreateOptions.DelayCreation, BitmapCacheOption.None);
        int width = frame.PixelWidth, height = frame.PixelHeight;
        stream.Position = 0;

        var bitmap = new BitmapImage();
        bitmap.BeginInit();
        bitmap.CacheOption = BitmapCacheOption.OnLoad;
        bitmap.StreamSource = stream;
        // Keep very large wallpapers within a single bounded bitmap, including portrait photos.
        if (Math.Max(width, height) > 4096)
        {
            if (width >= height) bitmap.DecodePixelWidth = 4096;
            else bitmap.DecodePixelHeight = 4096;
        }
        bitmap.EndInit();
        bitmap.Freeze();
        return bitmap;
    }

    internal void SetImage(BitmapSource? source, double radius)
    {
        _refresh.Stop();
        _source = source;
        _radius = Math.Clamp(radius, 0, 20);
        Background = source == null ? null : BrushFor(source);
        ScheduleBlur();
    }

    internal void SetBlur(double radius)
    {
        radius = Math.Clamp(radius, 0, 20);
        if (_radius == radius) return;
        _radius = radius;
        if (_source == null) return;
        if (radius == 0)
        {
            _refresh.Stop();
            Background = BrushFor(_source);
        }
        else ScheduleBlur();
    }

    private static ImageBrush BrushFor(BitmapSource source)
    {
        var brush = new ImageBrush(source) { Stretch = Stretch.UniformToFill, TileMode = TileMode.None };
        brush.Freeze();
        return brush;
    }

    private void ScheduleBlur()
    {
        _refresh.Stop();
        if (_source != null && _radius > 0 && ActualWidth > 0 && ActualHeight > 0)
            _refresh.Start();
    }

    internal void RefreshBlur()
    {
        _refresh.Stop();
        if (_source == null || _radius <= 0 || ActualWidth <= 0 || ActualHeight <= 0) return;
        try
        {
            // Rasterize only the visible crop with a small margin to avoid transparent blur edges.
            double scale = Math.Min(1, 1600 / Math.Max(ActualWidth, ActualHeight));
            int w = (int)Math.Ceiling(ActualWidth * scale);
            int h = (int)Math.Ceiling(ActualHeight * scale);
            double radius = _radius * scale;
            double pad = Math.Ceiling(radius) + 1;
            var layer = new DrawingVisual
            {
                Effect = new BlurEffect { Radius = radius, KernelType = KernelType.Gaussian }
            };
            using (var dc = layer.RenderOpen())
                dc.DrawRectangle(BrushFor(_source), null, new Rect(-pad, -pad, w + 2 * pad, h + 2 * pad));

            var root = new ContainerVisual();
            root.Children.Add(layer);
            var bitmap = new RenderTargetBitmap(w, h, 96, 96, PixelFormats.Pbgra32);
            bitmap.Render(root);
            bitmap.Freeze();
            Background = BrushFor(bitmap);
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or System.Runtime.InteropServices.COMException)
        {
            // Retain the original image on systems without a usable off-screen renderer.
            Background = BrushFor(_source);
        }
    }
}
