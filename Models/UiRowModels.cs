using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Media;
using SSDGuard.Models;
using SSDGuard.Utils;

namespace SSDGuard.Models;

/// <summary>
/// Bindable INotifyPropertyChanged row model for ProcessGrid.
/// Updating properties in-place avoids tearing down and rebuilding WPF DataGrid visual trees every 2 seconds.
/// </summary>
public sealed class ProcessRowModel : INotifyPropertyChanged
{
    public string ProcessKey { get; }

    private string _processName = string.Empty;
    private int _pid;
    private string _speedDisplay = "0 B/s";
    private string _last1MinDisplay = "0 B";
    private string _last1HourDisplay = "0 B";
    private string _todayTotalDisplay = "0 B";
    private string _stateBadge = string.Empty;
    private string _topFileShort = string.Empty;

    public ProcessSnapshotView Source { get; private set; }

    public string ProcessName { get => _processName; private set => SetField(ref _processName, value); }
    public int Pid { get => _pid; private set => SetField(ref _pid, value); }
    public string SpeedDisplay { get => _speedDisplay; private set => SetField(ref _speedDisplay, value); }
    public string Last1MinDisplay { get => _last1MinDisplay; private set => SetField(ref _last1MinDisplay, value); }
    public string Last1HourDisplay { get => _last1HourDisplay; private set => SetField(ref _last1HourDisplay, value); }
    public string TodayTotalDisplay { get => _todayTotalDisplay; private set => SetField(ref _todayTotalDisplay, value); }
    public string StateBadge { get => _stateBadge; private set => SetField(ref _stateBadge, value); }
    public string TopFileShort { get => _topFileShort; private set => SetField(ref _topFileShort, value); }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ProcessRowModel(ProcessSnapshotView snapshot)
    {
        ProcessKey = snapshot.ProcessKey;
        Source = snapshot;
        UpdateFrom(snapshot);
    }

    public void UpdateFrom(ProcessSnapshotView snap)
    {
        Source = snap;
        ProcessName = snap.ProcessName;
        Pid = snap.Pid;
        SpeedDisplay = snap.SpeedDisplay;
        Last1MinDisplay = snap.Last1MinDisplay;
        Last1HourDisplay = snap.Last1HourDisplay;
        TodayTotalDisplay = snap.TodayTotalDisplay;
        StateBadge = snap.StateBadge;
        TopFileShort = snap.TopFileShort;
    }

    private void SetField<T>(ref T field, T value, [CallerMemberName] string? prop = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(prop));
    }
}

/// <summary>
/// Bindable INotifyPropertyChanged row model for LeaderboardGrid.
/// </summary>
public sealed class LeaderboardRowModel : INotifyPropertyChanged
{
    private static readonly SolidColorBrush BrushCrit = Freeze(System.Windows.Media.Color.FromRgb(242, 63, 67));
    private static readonly SolidColorBrush BrushWarn = Freeze(System.Windows.Media.Color.FromRgb(240, 178, 50));
    private static readonly SolidColorBrush BrushMint = Freeze(System.Windows.Media.Color.FromRgb(185, 217, 193));

    private static SolidColorBrush Freeze(System.Windows.Media.Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }

    private int _rank;
    private string _processName = string.Empty;
    private string _volumeDisplay = string.Empty;
    private string _sharePercentDisplay = string.Empty;
    private double _barWidth = 4;
    private System.Windows.Media.Brush _barBrush = BrushMint;
    private int _anomalyCount;
    private string _pathHint = string.Empty;

    public int Rank { get => _rank; private set => SetField(ref _rank, value); }
    public string ProcessName { get => _processName; private set => SetField(ref _processName, value); }
    public string VolumeDisplay { get => _volumeDisplay; private set => SetField(ref _volumeDisplay, value); }
    public string SharePercentDisplay { get => _sharePercentDisplay; private set => SetField(ref _sharePercentDisplay, value); }
    public double BarWidth { get => _barWidth; private set => SetField(ref _barWidth, value); }
    public System.Windows.Media.Brush BarBrush { get => _barBrush; private set => SetField(ref _barBrush, value); }
    public int AnomalyCount { get => _anomalyCount; private set => SetField(ref _anomalyCount, value); }
    public string PathHint { get => _pathHint; private set => SetField(ref _pathHint, value); }

    public event PropertyChangedEventHandler? PropertyChanged;

    public void Update(int rank, string name, long volumeBytes, double sharePercent, int anomalyCount, string pathHint)
    {
        Rank = rank;
        ProcessName = name;
        VolumeDisplay = FormatHelper.FormatBytes(volumeBytes);
        SharePercentDisplay = $"{sharePercent:0.0}%";
        BarWidth = Math.Max(4, Math.Min(195, sharePercent * 1.95));
        BarBrush = sharePercent >= 40 ? BrushCrit : sharePercent >= 15 ? BrushWarn : BrushMint;
        AnomalyCount = anomalyCount;
        PathHint = pathHint;
    }

    private void SetField<T>(ref T field, T value, [CallerMemberName] string? prop = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(prop));
    }
}
