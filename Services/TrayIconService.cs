using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using SSDGuard.Models;
using SSDGuard.Utils;

namespace SSDGuard.Services;

/// <summary>
/// Manages the Windows System Tray icon (dynamically colored Sage-Mint/Amber/Red)
/// and native Windows Toast / Balloon notifications, with live multi-language support.
/// </summary>
public sealed class TrayIconService : IDisposable
{
    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    private static extern bool DestroyIcon(IntPtr handle);

    private readonly NotifyIcon _notifyIcon;
    private readonly Icon _normalIcon;
    private readonly Icon _warningIcon;
    private readonly Icon _criticalIcon;
    private readonly Icon _pausedIcon;
    private readonly ToolStripMenuItem _openMenuItem;
    private readonly ToolStripMenuItem _alertsMenuItem;
    private readonly ToolStripMenuItem _pauseMenuItem;
    private readonly ToolStripMenuItem _adminMenuItem;
    private readonly ToolStripMenuItem _updateMenuItem;
    private readonly ToolStripMenuItem _exitMenuItem;
    private readonly bool _isAdmin;

    private bool _lastPaused;
    private bool _disposed;

    public event Action? OpenRequested;
    public event Action? OpenAlertsRequested;
    public event Action? TogglePauseRequested;
    public event Action? ElevateRequested;
    public event Action? CheckUpdateRequested;
    public event Action? ExitRequested;

    public TrayIconService(bool isAdmin)
    {
        _isAdmin = isAdmin;
        _normalIcon = CreateShieldIcon(Color.FromArgb(145, 204, 168));  // Sage-Mint
        _warningIcon = CreateShieldIcon(Color.FromArgb(240, 178, 50));  // Amber
        _criticalIcon = CreateShieldIcon(Color.FromArgb(242, 63, 67));  // Red
        _pausedIcon = CreateShieldIcon(Color.FromArgb(128, 132, 142));  // Muted Slate

        var menu = new ContextMenuStrip();
        _openMenuItem = new ToolStripMenuItem();
        _openMenuItem.Click += (_, _) => OpenRequested?.Invoke();

        _alertsMenuItem = new ToolStripMenuItem();
        _alertsMenuItem.Click += (_, _) => OpenAlertsRequested?.Invoke();

        _pauseMenuItem = new ToolStripMenuItem();
        _pauseMenuItem.Click += (_, _) => TogglePauseRequested?.Invoke();

        _adminMenuItem = new ToolStripMenuItem { Enabled = !isAdmin };
        _adminMenuItem.Click += (_, _) => ElevateRequested?.Invoke();

        _updateMenuItem = new ToolStripMenuItem();
        _updateMenuItem.Click += (_, _) => CheckUpdateRequested?.Invoke();

        _exitMenuItem = new ToolStripMenuItem();
        _exitMenuItem.Click += (_, _) => ExitRequested?.Invoke();

        menu.Items.Add(_openMenuItem);
        menu.Items.Add(_alertsMenuItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_pauseMenuItem);
        menu.Items.Add(_adminMenuItem);
        menu.Items.Add(_updateMenuItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_exitMenuItem);

        _notifyIcon = new NotifyIcon
        {
            Icon = _normalIcon,
            Visible = true,
            Text = "SSDGuard",
            ContextMenuStrip = menu
        };

        _notifyIcon.DoubleClick += (_, _) => OpenRequested?.Invoke();
        _notifyIcon.BalloonTipClicked += (_, _) => OpenAlertsRequested?.Invoke();

        RefreshLanguage();
    }

    public void RefreshLanguage()
    {
        if (_disposed) return;
        _openMenuItem.Text = LocalizationService.T("TrayOpen");
        _alertsMenuItem.Text = LocalizationService.T("TrayAlerts");
        _pauseMenuItem.Text = _lastPaused ? LocalizationService.T("TrayResume") : LocalizationService.T("TrayPause");
        _adminMenuItem.Text = _isAdmin ? LocalizationService.T("TrayAdminActive") : LocalizationService.T("TraySwitchAdmin");
        _updateMenuItem.Text = LocalizationService.T("TrayCheckUpdate");
        _exitMenuItem.Text = LocalizationService.T("TrayExit");
    }

    public void UpdateStatus(double totalSpeedBytesPerSec, long todayTotalBytes, AlertSeverity worstSeverity, bool isPaused)
    {
        if (_disposed) return;
        _lastPaused = isPaused;

        _notifyIcon.Icon = isPaused ? _pausedIcon
            : worstSeverity == AlertSeverity.Critical ? _criticalIcon
            : worstSeverity == AlertSeverity.Warning ? _warningIcon
            : _normalIcon;

        _pauseMenuItem.Text = isPaused ? LocalizationService.T("TrayResume") : LocalizationService.T("TrayPause");

        string status = isPaused ? LocalizationService.T("StateSuspended") : FormatHelper.FormatSpeed(totalSpeedBytesPerSec);
        string tip = $"SSDGuard | {status}\n{LocalizationService.T("ColToday")}: {FormatHelper.FormatBytes(todayTotalBytes)}";
        if (tip.Length > 63) tip = tip[..63];
        _notifyIcon.Text = tip;
    }

    public void ShowAnomalyNotification(AnomalyAlert alert)
    {
        if (_disposed) return;

        string title = alert.Severity == AlertSeverity.Critical
            ? LocalizationService.T("TrayAlertCrit", alert.ProcessName)
            : LocalizationService.T("TrayAlertWarn", alert.ProcessName);

        string topFileHint = alert.TopFiles.Count > 0
            ? $"\n{FormatHelper.ShortenPath(alert.TopFiles[0].FilePath, 44)}"
            : "";

        string firstTip = alert.Diagnosis.Countermeasures.Count > 0
            ? $"\n{Truncate(alert.Diagnosis.Countermeasures[0], 56)}"
            : "";

        string body = $"{alert.TriggerReason}{topFileHint}{firstTip}\n{LocalizationService.T("TrayAlertHint")}";

        var icon = alert.Severity == AlertSeverity.Critical ? ToolTipIcon.Error : ToolTipIcon.Warning;
        _notifyIcon.ShowBalloonTip(8000, title, body, icon);
    }

    public void ShowInfoNotification(string title, string message)
    {
        if (_disposed) return;
        _notifyIcon.ShowBalloonTip(5000, title, message, ToolTipIcon.Info);
    }

    private static string Truncate(string text, int maxLen)
    {
        return text.Length <= maxLen ? text : text[..(maxLen - 1)] + "…";
    }

    private static Icon CreateShieldIcon(Color accentColor)
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            var shieldPoints = new[]
            {
                new PointF(16, 2),
                new PointF(28, 7),
                new PointF(27, 17),
                new PointF(16, 30),
                new PointF(5, 17),
                new PointF(4, 7)
            };

            using var fillBrush = new SolidBrush(accentColor);
            using var pen = new Pen(Color.FromArgb(242, 239, 230), 2f);

            g.FillPolygon(fillBrush, shieldPoints);
            g.DrawPolygon(pen, shieldPoints);

            using var innerBrush = new SolidBrush(Color.FromArgb(8, 14, 19));
            g.FillRectangle(innerBrush, 10, 12, 12, 8);
            using var dotBrush = new SolidBrush(Color.FromArgb(237, 247, 206));
            g.FillEllipse(dotBrush, 18, 14, 3, 3);
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            return (Icon)Icon.FromHandle(hIcon).Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _normalIcon.Dispose();
        _warningIcon.Dispose();
        _criticalIcon.Dispose();
        _pausedIcon.Dispose();
    }
}
