using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SSDGuard.Utils;

/// <summary>
/// Frame-rate-independent exponential ease-out mouse-wheel smooth scrolling
/// for ScrollViewer, DataGrid, and ListBox controls (60/120/240Hz silky inertia, 0% idle CPU).
/// </summary>
public static class SmoothScrollBehavior
{
    public static readonly DependencyProperty IsEnabledProperty =
        DependencyProperty.RegisterAttached(
            "IsEnabled",
            typeof(bool),
            typeof(SmoothScrollBehavior),
            new PropertyMetadata(false, OnIsEnabledChanged));

    public static bool GetIsEnabled(DependencyObject obj) => (bool)obj.GetValue(IsEnabledProperty);
    public static void SetIsEnabled(DependencyObject obj, bool value) => obj.SetValue(IsEnabledProperty, value);

    private sealed class ScrollAnimator
    {
        public ScrollViewer Viewer { get; }
        public double TargetOffset { get; set; }
        public double CurrentOffset { get; set; }
        public bool IsAnimating { get; set; }
        public long LastTimestamp { get; set; }

        public ScrollAnimator(ScrollViewer viewer)
        {
            Viewer = viewer;
            CurrentOffset = viewer.VerticalOffset;
            TargetOffset = viewer.VerticalOffset;
        }
    }

    private static readonly Dictionary<ScrollViewer, ScrollAnimator> ActiveAnimators = new();
    private static bool _renderingHooked;

    public static bool IsAnyScrolling => _renderingHooked;

    private static void OnIsEnabledChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not UIElement element) return;

        if ((bool)e.NewValue)
        {
            element.PreviewMouseWheel += Element_PreviewMouseWheel;
            element.PreviewMouseDown += Element_PreviewMouseDown;
            if (element is FrameworkElement fe)
            {
                fe.Unloaded += Element_Unloaded;
            }
        }
        else
        {
            element.PreviewMouseWheel -= Element_PreviewMouseWheel;
            element.PreviewMouseDown -= Element_PreviewMouseDown;
            if (element is FrameworkElement fe)
            {
                fe.Unloaded -= Element_Unloaded;
            }
        }
    }

    private static void Element_PreviewMouseDown(object sender, MouseButtonEventArgs e)
    {
        var sv = FindScrollViewer(sender as DependencyObject);
        if (sv != null && ActiveAnimators.TryGetValue(sv, out var anim))
        {
            anim.IsAnimating = false;
            anim.TargetOffset = sv.VerticalOffset;
            anim.CurrentOffset = sv.VerticalOffset;
        }
    }

    private static void Element_Unloaded(object sender, RoutedEventArgs e)
    {
        var sv = FindScrollViewer(sender as DependencyObject);
        if (sv != null)
        {
            ActiveAnimators.Remove(sv);
            CheckUnhookRendering();
        }
    }

    private static void Element_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled || e.Delta == 0) return;

        var sv = FindScrollViewer(sender as DependencyObject);
        if (sv == null || sv.ScrollableHeight <= 0) return;

        // Virtualizing panels already support pixel scrolling. Keep their scrolling delegate.
        if (sv.CanContentScroll && !(sender is ItemsControl items &&
            VirtualizingPanel.GetScrollUnit(items) == ScrollUnit.Pixel))
        {
            sv.CanContentScroll = false;
        }

        if (!ActiveAnimators.TryGetValue(sv, out var anim))
        {
            anim = new ScrollAnimator(sv);
            ActiveAnimators[sv] = anim;
        }

        if (!anim.IsAnimating)
        {
            anim.CurrentOffset = sv.VerticalOffset;
            anim.TargetOffset = sv.VerticalOffset;
            anim.LastTimestamp = Stopwatch.GetTimestamp();
        }

        // Smooth responsive delta (~96px per standard 120 wheel notch)
        double step = -(e.Delta / 120.0) * 96.0;
        anim.TargetOffset = Math.Clamp(anim.TargetOffset + step, 0.0, sv.ScrollableHeight);
        anim.IsAnimating = true;

        EnsureRenderingHooked();
        e.Handled = true;
    }

    private static void EnsureRenderingHooked()
    {
        if (!_renderingHooked)
        {
            _renderingHooked = true;
            CompositionTarget.Rendering += CompositionTarget_Rendering;
        }
    }

    private static void CheckUnhookRendering()
    {
        if (!_renderingHooked) return;
        foreach (var anim in ActiveAnimators.Values)
        {
            if (anim.IsAnimating) return;
        }
        _renderingHooked = false;
        CompositionTarget.Rendering -= CompositionTarget_Rendering;
    }

    private static void CompositionTarget_Rendering(object? sender, EventArgs e)
    {
        long now = Stopwatch.GetTimestamp();
        bool anyActive = false;

        foreach (var anim in ActiveAnimators.Values)
        {
            if (!anim.IsAnimating) continue;

            double dt = (now - anim.LastTimestamp) / (double)Stopwatch.Frequency;
            anim.LastTimestamp = now;
            if (dt <= 0 || dt > 0.1) dt = 1.0 / 60.0;

            // Clamp target in case content height shrank dynamically
            double maxOffset = anim.Viewer.ScrollableHeight;
            if (anim.TargetOffset > maxOffset) anim.TargetOffset = maxOffset;

            double diff = anim.TargetOffset - anim.CurrentOffset;
            if (Math.Abs(diff) < 0.35)
            {
                anim.CurrentOffset = anim.TargetOffset;
                anim.Viewer.ScrollToVerticalOffset(anim.TargetOffset);
                anim.IsAnimating = false;
            }
            else
            {
                // Frame-rate independent exponential ease-out (snappy yet buttery smooth)
                double factor = 1.0 - Math.Exp(-14.5 * dt);
                anim.CurrentOffset += diff * factor;
                anim.Viewer.ScrollToVerticalOffset(anim.CurrentOffset);
                anyActive = true;
            }
        }

        if (!anyActive)
        {
            CheckUnhookRendering();
        }
    }

    private static ScrollViewer? FindScrollViewer(DependencyObject? root)
    {
        if (root == null) return null;
        if (root is ScrollViewer sv) return sv;

        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            var found = FindScrollViewer(child);
            if (found != null) return found;
        }
        return null;
    }
}
