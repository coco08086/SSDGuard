using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Interop;
using System.Windows.Threading;
using SSDGuard.Models;
using SSDGuard.Native;
using SSDGuard.Services;
using SSDGuard.Utils;

namespace SSDGuard;

public class AlertListItemView
{
    private static readonly SolidColorBrush BrushCrit = Freeze(System.Windows.Media.Color.FromRgb(242, 63, 67));
    private static readonly SolidColorBrush BrushWarn = Freeze(System.Windows.Media.Color.FromRgb(240, 178, 50));
    private static readonly SolidColorBrush BrushInfo = Freeze(System.Windows.Media.Color.FromRgb(185, 217, 193));
    private static SolidColorBrush Freeze(System.Windows.Media.Color c) { var b = new SolidColorBrush(c); b.Freeze(); return b; }

    public AnomalyAlert Alert { get; init; } = new();
    public string HeaderLine => $"{Marker} {Alert.ProcessName} — {FormatHelper.FormatAnomalyType(Alert.AnomalyType)}";
    private string Marker => Alert.Severity switch
    {
        AlertSeverity.Info => LocalizationService.T("StateRecorded"),
        AlertSeverity.Critical => "●",
        _ => "▲"
    };
    public string TimeText => Alert.Timestamp.ToString("MM/dd HH:mm:ss");
    public string TriggerReason => Alert.TriggerReason;
    public string CategoryText => $"{Alert.Diagnosis.Category} · {Alert.CurrentSpeedMBps:0.0} MB/s";
    public System.Windows.Media.Brush AccentBrush => Alert.Severity switch
    {
        AlertSeverity.Info => BrushInfo,
        AlertSeverity.Critical => BrushCrit,
        _ => BrushWarn
    };
}

public partial class MainWindow : Window
{
    private static readonly SolidColorBrush BrushDotIdle = FreezeBrush(128, 132, 142);
    private static readonly SolidColorBrush BrushDotOk = FreezeBrush(35, 165, 90);
    private static readonly SolidColorBrush BrushDotWarn = FreezeBrush(240, 178, 50);
    private static readonly SolidColorBrush BrushDotCrit = FreezeBrush(242, 63, 67);
    private static readonly SolidColorBrush BrushTextSignal = FreezeBrush(237, 247, 206);
    private static readonly SolidColorBrush BrushTextBody = FreezeBrush(196, 209, 215);
    private static readonly SolidColorBrush BrushTextDim = FreezeBrush(127, 151, 161);
    private static readonly SolidColorBrush BrushTextReason = FreezeBrush(143, 169, 178);
    private static readonly SolidColorBrush BrushTextPath = FreezeBrush(230, 236, 238);
    private static readonly SolidColorBrush BrushMint = FreezeBrush(185, 217, 193);
    private static readonly SolidColorBrush BrushFileCardBg = FreezeBrushArgb(80, 7, 19, 24);
    private static readonly System.Windows.Media.FontFamily MonoFont = new("Consolas");

    private static SolidColorBrush FreezeBrush(byte r, byte g, byte b)
    {
        var br = new SolidColorBrush(System.Windows.Media.Color.FromRgb(r, g, b));
        br.Freeze();
        return br;
    }

    private static SolidColorBrush FreezeBrushArgb(byte a, byte r, byte g, byte b)
    {
        var br = new SolidColorBrush(System.Windows.Media.Color.FromArgb(a, r, g, b));
        br.Freeze();
        return br;
    }

    private readonly MonitorCoordinator _coordinator;
    private readonly StorageService _storage;
    private readonly TrayIconService _tray;
    private readonly Action _exitAppAction;

    // Persistent ObservableCollections bound ONCE to DataGrids (zero visual-tree rebuild stutter!)
    private ObservableCollection<ProcessRowModel> _processRows = new();
    private readonly ObservableCollection<LeaderboardRowModel> _leaderboardRows = new();

    private MonitorTickSnapshot? _latestSnapshot;
    private string? _selectedProcessKey;
    private string? _lastInspectorDiagSig;
    private string? _lastInspectorFilesSig;
    private string? _lastInspectorAiSig;
    private AiAssessment? _lastSelectedInspectorAi;
    private AnomalyAlert? _selectedAlert;
    private int _currentSectionIndex;
    private bool _allowClose;
    private bool _isLoadingSettings;
    private bool _isConfiguringAi;
    private bool _isUpdatingGridSelection;
    private bool _isCheckingUpdate;
    private UpdateCheckResult? _latestUpdateResult;

    public MainWindow(
        MonitorCoordinator coordinator,
        StorageService storage,
        TrayIconService tray,
        Action exitAppAction)
    {
        InitializeComponent();

        _coordinator = coordinator;
        _storage = storage;
        _tray = tray;
        _exitAppAction = exitAppAction;
        SourceInitialized += (_, _) => ApplyRenderingMode();

        // Bind ObservableCollections once for smooth, zero-stutter in-place updates
        ProcessGrid.ItemsSource = _processRows;
        LeaderboardGrid.ItemsSource = _leaderboardRows;

        InitLanguageSelectors();
        LoadSettingsIntoUi();
        ApplyLocalization();
        ApplyBackgroundAppearance();
        RefreshAlertsList();
        SwitchSection(0);

        _coordinator.SnapshotUpdated += OnSnapshotUpdated;
        _coordinator.AnomalyDetected += OnAnomalyDetected;

        if (_coordinator.Config.CheckUpdatesOnStartup)
        {
            _ = StartupSilentUpdateCheckAsync();
        }
    }

    private async Task StartupSilentUpdateCheckAsync()
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(8));
            await Dispatcher.InvokeAsync(async () => await RunUpdateCheckAsync(userInitiated: false));
        }
        catch { }
    }

    public void OpenAndCheckForUpdates()
    {
        ShowAndActivate(4);
        _ = RunUpdateCheckAsync(userInitiated: true);
    }

    private void InitLanguageSelectors()
    {
        _isLoadingSettings = true;
        try
        {
            QuickLangComboBox.ItemsSource = LocalizationService.SupportedLanguages;
            QuickLangComboBox.DisplayMemberPath = "NativeName";
            QuickLangComboBox.SelectedValuePath = "Code";

            SettingsLangComboBox.ItemsSource = LocalizationService.SupportedLanguages;
            SettingsLangComboBox.DisplayMemberPath = "NativeName";
            SettingsLangComboBox.SelectedValuePath = "Code";

            string current = LocalizationService.CurrentLanguage;
            QuickLangComboBox.SelectedValue = current;
            SettingsLangComboBox.SelectedValue = current;
        }
        finally
        {
            _isLoadingSettings = false;
        }
    }

    private void ApplyLocalization()
    {
        Title = LocalizationService.T("AppTitle");

        // Left Nav Rail
        NavMonitorText.Text = LocalizationService.T("NavMonitor");
        NavAlertsText.Text = LocalizationService.T("NavAlerts");
        NavLeaderboardText.Text = LocalizationService.T("NavLeaderboard");
        NavHealthText.Text = LocalizationService.T("NavHealth");
        NavSettingsText.Text = LocalizationService.T("NavSettings");
        ElevateButton.Content = LocalizationService.T("BtnElevate");
        PauseButton.Content = _coordinator.IsPaused ? LocalizationService.T("BtnResume") : LocalizationService.T("BtnPause");
        TestNotifyButton.Content = LocalizationService.T("BtnTestNotify");
        CheckUpdateRailButton.Content = _latestUpdateResult?.HasUpdate == true
            ? LocalizationService.T("BtnCheckUpdateNew")
            : LocalizationService.T("BtnCheckUpdate");
        ExitButton.Content = LocalizationService.T("BtnExit");

        // KPI Labels
        KpiSpeedLabel.Text = LocalizationService.T("KpiSpeed");
        KpiHourLabel.Text = LocalizationService.T("KpiHour");
        KpiTodayAlertsLabel.Text = LocalizationService.T("KpiTodayAlerts");

        // Section title
        UpdateSectionTitle(_currentSectionIndex);

        // Monitor View
        SearchPlaceholder.Text = LocalizationService.T("SearchPlaceholder");
        LabelSortText.Text = LocalizationService.T("LabelSort");
        SortItem0.Content = LocalizationService.T("SortSpeed");
        SortItem1.Content = LocalizationService.T("Sort1Min");
        SortItem2.Content = LocalizationService.T("Sort1Hour");
        SortItem3.Content = LocalizationService.T("SortToday");
        HideZeroSpeedCheck.Content = LocalizationService.T("CheckActiveOnly");

        ColProcName.Header = LocalizationService.T("ColProcess");
        ColProcPid.Header = LocalizationService.T("ColPid");
        ColProcSpeed.Header = LocalizationService.T("ColSpeed");
        ColProc1Min.Header = LocalizationService.T("Col1Min");
        ColProc1Hour.Header = LocalizationService.T("Col1Hour");
        ColProcToday.Header = LocalizationService.T("ColToday");
        ColProcStatus.Header = LocalizationService.T("ColStatus");
        ColProcFile.Header = LocalizationService.T("ColTargetFile");

        // Inspector
        InspPanelTitleText.Text = LocalizationService.T("InspTitle");
        InspectorEmptyHint.Text = LocalizationService.T("InspEmpty");
        InspAiHeader.Text = LocalizationService.T("InspAiHeader");
        InspOpenExeBtn.Content = LocalizationService.T("BtnOpenExe");
        InspOpenTargetBtn.Content = LocalizationService.T("BtnOpenTarget");
        InspLowerIoBtn.Content = LocalizationService.T("BtnLowerIo");
        InspKillBtn.Content = LocalizationService.T("BtnKill");
        InspSnoozeBtn.Content = LocalizationService.T("BtnSnooze");
        InspWhitelistBtn.Content = BehaviorPolicy.Text("智慧信任 ▾", "Smart trust ▾");
        InspCopyBtn.Content = LocalizationService.T("BtnCopyReport");
        InspCounterHeader.Text = LocalizationService.T("HeaderCountermeasures");
        InspFilesHeader.Text = LocalizationService.T("HeaderTargetFiles");

        // Alerts View
        AlertsHeaderText.Text = LocalizationService.T("AlertsHeader");
        ClearAlertsBtn.Content = LocalizationService.T("BtnClearAlerts");
        AlertDetailHeaderText.Text = LocalizationService.T("AlertDetailHeader");
        AlertDetailEmptyHint.Text = LocalizationService.T("AlertDetailEmpty");
        AlertOpenExeBtn.Content = LocalizationService.T("BtnOpenExe");
        AlertOpenTargetBtn.Content = LocalizationService.T("BtnOpenTarget");
        AlertWhitelistBtn.Content = BehaviorPolicy.Text("行為回饋與信任 ▾", "Feedback & trust ▾");
        AlertCopyBtn.Content = LocalizationService.T("BtnCopyFullReport");
        AlertStepsHeaderText.Text = LocalizationService.T("AlertStepsHeader");
        AlertFilesHeaderText.Text = LocalizationService.T("AlertFilesHeader");

        // Leaderboard View
        RankTodayRadio.Content = LocalizationService.T("RankToday");
        RankHourRadio.Content = LocalizationService.T("RankHour");
        ColRankProc.Header = LocalizationService.T("ColProcess");
        ColRankVol.Header = LocalizationService.T("ColVolume");
        ColRankShare.Header = LocalizationService.T("ColShare");
        ColRankBar.Header = LocalizationService.T("ColShareBar");
        ColRankAlerts.Header = LocalizationService.T("ColAlertsToday");
        ColRankPath.Header = LocalizationService.T("ColPathHint");

        // Health & Trend View
        HealthSmartHeaderText.Text = LocalizationService.T("HealthSmartHeader");
        HealthTrendHeaderText.Text = LocalizationService.T("HealthTrendHeader");
        BtnRefreshSmart.Content = LocalizationService.T("BtnRefreshSmart");

        // Settings View
        SecAppearanceText.Text = LocalizationService.T("SecAppearance");
        LabelLanguageText.Text = LocalizationService.T("LabelLanguage");
        CfgUseBgCheck.Content = LocalizationService.T("CheckUseBg");
        SoftwareRenderingText.Text = LocalizationService.T("CheckSoftwareRendering");
        BtnChooseBg.Content = LocalizationService.T("BtnChooseBg");
        BtnResetBg.Content = LocalizationService.T("BtnResetBg");
        LabelBlurText.Text = LocalizationService.T("LabelBlur");
        LabelScrimText.Text = LocalizationService.T("LabelScrim");

        SecLocalAiText.Text = LocalizationService.T("SecLocalAi");
        CfgEnableAiText.Text = LocalizationService.T("CheckEnableAi");
        LabelAiDeviceText.Text = LocalizationService.T("LabelAiDevice");
        AiDevAuto.Content = LocalizationService.T("AiDevAuto");
        AiDevGpu.Content = LocalizationService.T("AiDevGpu");
        AiDevNpu.Content = LocalizationService.T("AiDevNpu");
        AiDevCpu.Content = LocalizationService.T("AiDevCpu");
        BtnDeleteAiModel.Content = LocalizationService.T("BtnDeleteAiModel");
        RefreshAiStatusUi();

        SecBurstText.Text = LocalizationService.T("SecBurst");
        LblBurstSpeed.Text = LocalizationService.T("CfgBurstSpeed");
        HintBurstSpeedText.Text = LocalizationService.T("HintBurstSpeed");
        LblBurstSec.Text = LocalizationService.T("CfgBurstSec");
        HintBurstSecText.Text = LocalizationService.T("HintBurstSec");
        LblBurstMin.Text = LocalizationService.T("CfgBurstMin");
        HintBurstMinText.Text = LocalizationService.T("HintBurstMin");

        SecStealthText.Text = LocalizationService.T("SecStealth");
        LblHourMB.Text = LocalizationService.T("CfgHourMB");
        HintHourMBText.Text = LocalizationService.T("HintHourMB");
        LblDailyGB.Text = LocalizationService.T("CfgDailyGB");
        HintDailyGBText.Text = LocalizationService.T("HintDailyGB");
        LblTrickle.Text = LocalizationService.T("CfgTrickle");
        HintTrickleText.Text = LocalizationService.T("HintTrickle");
        LblCooldown.Text = LocalizationService.T("CfgCooldown");
        HintCooldownText.Text = LocalizationService.T("HintCooldown");

        SecSystemText.Text = LocalizationService.T("SecSystem");
        CfgSmartFilterCheck.Content = LocalizationService.T("CheckSmartFilter");
        CfgRoutineText.Text = LocalizationService.T("CheckRoutine");
        CfgOnlySsdCheck.Content = LocalizationService.T("CheckOnlySsd");
        CfgNotifyCheck.Content = LocalizationService.T("CheckNotify");
        CfgTrayCloseCheck.Content = LocalizationService.T("CheckTrayClose");
        CfgStartMinCheck.Content = LocalizationService.T("CheckStartMin");
        CfgAutoStartCheck.Content = LocalizationService.T("CheckAutoStart");
        CfgElevatedAutoStartCheck.Content = LocalizationService.T("CheckElevatedAutoStart");
        BtnSaveSettings.Content = LocalizationService.T("BtnSaveSettings");
        BtnOpenDataDir.Content = LocalizationService.T("BtnOpenDataDir");

        SecWhitelistText.Text = LocalizationService.T("SecWhitelist");
        WhitelistHintText.Text = BehaviorPolicy.Text("永久白名單會完全停用警報。建議從程序詳情選擇智慧信任。", "Permanent exclusions disable all alerts. Use Smart trust in process details for conditional filtering.");
        BtnAddWhitelist.Content = LocalizationService.T("BtnAdd");
        BtnRemoveWhitelist.Content = LocalizationService.T("BtnRemove");

        // Updates Card
        SecUpdatesText.Text = LocalizationService.T("SecUpdates");
        UpdateCurrentVerText.Text = LocalizationService.T("UpdateCurrentVer", UpdateService.GetCurrentVersionString());
        CfgCheckUpdateStartupCheck.Content = LocalizationService.T("CheckUpdateOnStartup");
        BtnCheckUpdateNow.Content = LocalizationService.T("BtnCheckNow");
        BtnInstallUpdate.Content = LocalizationService.T("BtnInstallUpdate");
        BtnOpenReleasePage.Content = LocalizationService.T("BtnOpenRelease");
        RefreshUpdateStatusText();

        // Keycap Footer
        KeyTabText.Text = LocalizationService.T("KeyTab");
        KeySearchText.Text = LocalizationService.T("KeySearch");
        KeyPauseText.Text = LocalizationService.T("KeyPause");
        KeyMinimizeText.Text = LocalizationService.T("KeyMinimize");
        StatusFooterText.Text = LocalizationService.T("FooterDefault");

        // Force inspector re-render on language change
        _lastInspectorDiagSig = null;
        _lastInspectorFilesSig = null;
        _lastInspectorAiSig = null;

        // Refresh Tray & live views
        _tray.RefreshLanguage();
        UpdateBackgroundPathLabel();

        if (_latestSnapshot != null)
        {
            UpdateHeaderAndKpis(_latestSnapshot);
            if (_currentSectionIndex == 0)
            {
                RefreshProcessGrid(_latestSnapshot);
                UpdateSelectedInspector(_latestSnapshot);
            }
            else if (_currentSectionIndex == 2)
            {
                RefreshLeaderboard(_latestSnapshot);
            }
            else if (_currentSectionIndex == 3)
            {
                _ = RefreshHealthAndTrendAsync(forceTopologyRefresh: false);
            }
        }
        else
        {
            ModeBadgeText.Text = Win32ProcessApi.IsRunningAsAdministrator()
                ? LocalizationService.T("ModeAdminEtw")
                : LocalizationService.T("ModeStandard");
            ModeSubText.Text = Win32ProcessApi.IsRunningAsAdministrator()
                ? LocalizationService.T("ModeNoteEtw")
                : LocalizationService.T("ModeNoteStd");
        }

        RefreshAlertsList();
        if (_selectedAlert != null) RenderSelectedAlert(_selectedAlert);
    }

    private void LanguageCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isLoadingSettings) return;
        if (sender is not System.Windows.Controls.ComboBox cb || cb.SelectedValue is not string code) return;

        _isLoadingSettings = true;
        try
        {
            QuickLangComboBox.SelectedValue = code;
            SettingsLangComboBox.SelectedValue = code;
        }
        finally
        {
            _isLoadingSettings = false;
        }

        LocalizationService.SetLanguage(code);
        _coordinator.Config.Language = code;
        _coordinator.UpdateConfig(_coordinator.Config);
        ApplyLocalization();

        string nativeName = LocalizationService.SupportedLanguages
            .FirstOrDefault(l => l.Code.Equals(code, StringComparison.OrdinalIgnoreCase))?.NativeName ?? code;
        SetFooterStatus(LocalizationService.T("StatusLangChanged", nativeName));
    }

    public void ShowAndActivate(int sectionIndex = -1)
    {
        if (sectionIndex >= 0 && sectionIndex <= 4)
            SwitchSection(sectionIndex);

        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    private void SwitchSection(int index)
    {
        _currentSectionIndex = index;
        ViewMonitor.Visibility = index == 0 ? Visibility.Visible : Visibility.Collapsed;
        ViewAlerts.Visibility = index == 1 ? Visibility.Visible : Visibility.Collapsed;
        ViewLeaderboard.Visibility = index == 2 ? Visibility.Visible : Visibility.Collapsed;
        ViewHealth.Visibility = index == 3 ? Visibility.Visible : Visibility.Collapsed;
        ViewSettings.Visibility = index == 4 ? Visibility.Visible : Visibility.Collapsed;

        NavMonitor.IsChecked = index == 0;
        NavAlerts.IsChecked = index == 1;
        NavLeaderboard.IsChecked = index == 2;
        NavHealth.IsChecked = index == 3;
        NavSettings.IsChecked = index == 4;

        UpdateSectionTitle(index);

        if (index == 3)
        {
            _ = RefreshHealthAndTrendAsync(forceTopologyRefresh: false);
        }

        if (_latestSnapshot != null)
        {
            if (index == 0)
            {
                RefreshProcessGrid(_latestSnapshot);
                UpdateSelectedInspector(_latestSnapshot);
            }
            else if (index == 2)
            {
                RefreshLeaderboard(_latestSnapshot);
            }
        }
    }

    private void UpdateSectionTitle(int index)
    {
        switch (index)
        {
            case 0:
                SectionEyebrowText.Text = "LIVE MONITOR · REAL-TIME DISK TELEMETRY";
                SectionTitleText.Text = LocalizationService.T("SecTitle0");
                break;
            case 1:
                SectionEyebrowText.Text = "ANOMALY LOG · ROOT CAUSE & COUNTERMEASURES";
                SectionTitleText.Text = LocalizationService.T("SecTitle1");
                break;
            case 2:
                SectionEyebrowText.Text = "WRITE RANKING · STEALTH WRITER DETECTOR";
                SectionTitleText.Text = LocalizationService.T("SecTitle2");
                break;
            case 3:
                SectionEyebrowText.Text = "HARDWARE TELEMETRY · NVME SMART & 30-DAY WRITE TREND";
                SectionTitleText.Text = LocalizationService.T("SecTitle4");
                break;
            case 4:
                SectionEyebrowText.Text = "PREFERENCES · LANGUAGE, THEME & THRESHOLDS";
                SectionTitleText.Text = LocalizationService.T("SecTitle3");
                break;
        }
    }

    private void UpdateBackgroundPathLabel()
    {
        var cfg = _coordinator.Config;
        if (!cfg.UseBackgroundImage)
        {
            BgCurrentPathText.Text = LocalizationService.T("BgDisabledLabel");
        }
        else if (!string.IsNullOrWhiteSpace(cfg.CustomBackgroundPath))
        {
            BgCurrentPathText.Text = BackdropImage.Background == null
                ? LocalizationService.T("BgLoadFailed")
                : LocalizationService.T("BgCustomLabel", cfg.CustomBackgroundPath);
        }
        else
        {
            BgCurrentPathText.Text = LocalizationService.T("BgDefaultLabel");
        }
    }

    private void ApplyRenderingMode()
    {
        // The native handle exists before the root visual is attached on tray startup.
        var handle = new WindowInteropHelper(this).Handle;
        if (handle != IntPtr.Zero && HwndSource.FromHwnd(handle)?.CompositionTarget is { } target)
        {
            target.RenderMode = _coordinator.Config.UseSoftwareRendering
                ? RenderMode.SoftwareOnly : RenderMode.Default;
        }
    }

    private void ApplyScrim()
    {
        BackdropScrim.Opacity = BackdropBottomScrim.Opacity =
            Math.Clamp(_coordinator.Config.BackgroundScrimOpacity, 0.35, 0.95);
    }

    private bool ApplyBackgroundAppearance()
    {
        var cfg = _coordinator.Config;
        ApplyScrim();
        if (cfg.UseBackgroundImage && !string.IsNullOrWhiteSpace(cfg.CustomBackgroundPath))
        {
            try
            {
                BackdropImage.SetImage(WindowBackdrop.Load(cfg.CustomBackgroundPath), cfg.BackgroundBlurRadius);
                UpdateBackgroundPathLabel();
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException
                or ArgumentException or FormatException or InvalidOperationException or System.Runtime.InteropServices.COMException)
            {
                BackdropImage.SetImage(null, 0);
                BgCurrentPathText.Text = LocalizationService.T("BgLoadFailed");
                return false;
            }
        }
        BackdropImage.SetImage(null, 0);
        UpdateBackgroundPathLabel();
        return true;
    }

    public void TogglePause()
    {
        _coordinator.IsPaused = !_coordinator.IsPaused;
        PauseButton.Content = _coordinator.IsPaused ? LocalizationService.T("BtnResume") : LocalizationService.T("BtnPause");
        SetFooterStatus(_coordinator.IsPaused ? LocalizationService.T("StatusPaused") : LocalizationService.T("StatusResumed"));
    }

    public void RequestElevation()
    {
        if (Win32ProcessApi.IsRunningAsAdministrator()) return;

        var confirm = System.Windows.MessageBox.Show(
            LocalizationService.T("MsgElevateBody"),
            LocalizationService.T("MsgElevateTitle"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes) return;

        if (ProcessActionService.RelaunchAsAdministrator())
        {
            _allowClose = true;
            _exitAppAction();
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose && _coordinator.Config.MinimizeToTrayOnClose)
        {
            e.Cancel = true;
            Hide();
            Win32ProcessApi.TrimSelfMemory();
            _tray.ShowInfoNotification(
                LocalizationService.T("TrayMinimizedTitle"),
                LocalizationService.T("TrayMinimizedBody"));
            return;
        }

        base.OnClosing(e);
    }

    private void Window_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        bool typingInInput = Keyboard.FocusedElement is System.Windows.Controls.TextBox;

        if (e.Key == Key.Escape)
        {
            if (typingInInput)
            {
                Keyboard.ClearFocus();
                e.Handled = true;
                return;
            }
            if (_coordinator.Config.MinimizeToTrayOnClose)
            {
                Hide();
                Win32ProcessApi.TrimSelfMemory();
                e.Handled = true;
            }
            return;
        }

        if (typingInInput) return;

        switch (e.Key)
        {
            case Key.D1:
            case Key.NumPad1:
                SwitchSection(0);
                e.Handled = true;
                break;
            case Key.D2:
            case Key.NumPad2:
                SwitchSection(1);
                e.Handled = true;
                break;
            case Key.D3:
            case Key.NumPad3:
                SwitchSection(2);
                e.Handled = true;
                break;
            case Key.D4:
            case Key.NumPad4:
                SwitchSection(3);
                e.Handled = true;
                break;
            case Key.D5:
            case Key.NumPad5:
                SwitchSection(4);
                e.Handled = true;
                break;
            case Key.OemQuestion:
            case Key.Divide:
                SwitchSection(0);
                SearchBox.Focus();
                e.Handled = true;
                break;
            case Key.P:
                TogglePause();
                e.Handled = true;
                break;
            case Key.T:
                TestNotificationButton_Click(this, new RoutedEventArgs());
                e.Handled = true;
                break;
        }
    }

    private void OnSnapshotUpdated(MonitorTickSnapshot snapshot)
    {
        // Use DispatcherPriority.Background so user mouse input & 120Hz smooth scrolling ALWAYS stay silky smooth!
        Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
        {
            _latestSnapshot = snapshot;

            var worst = snapshot.Processes.Any(p => p.Status == AlertSeverity.Critical && !p.IsWhitelisted && !p.IsSnoozed)
                ? AlertSeverity.Critical
                : snapshot.Processes.Any(p => p.Status == AlertSeverity.Warning && !p.IsWhitelisted && !p.IsSnoozed)
                    ? AlertSeverity.Warning
                    : AlertSeverity.Info;

            _tray.UpdateStatus(snapshot.TotalWriteBytesPerSec, snapshot.TodayTotalBytes, worst, snapshot.IsPaused);

            // Skip all WPF layout/rendering work when minimized to tray!
            if (!IsVisible || WindowState == WindowState.Minimized)
                return;

            UpdateHeaderAndKpis(snapshot);
            UpdateSparkline(snapshot.SpeedHistoryMBps);
            LastTickText.Text = DateTime.Now.ToString("HH:mm:ss");

            // Defer list churn while user is actively mouse-wheel smooth scrolling
            if (SmoothScrollBehavior.IsAnyScrolling)
                return;

            if (_currentSectionIndex == 0)
            {
                RefreshProcessGrid(snapshot);
                UpdateSelectedInspector(snapshot);
            }
            else if (_currentSectionIndex == 2)
            {
                RefreshLeaderboard(snapshot);
            }
        });
    }

    private void OnAnomalyDetected(AnomalyAlert alert)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (alert.Severity != AlertSeverity.Info && _coordinator.Config.EnableNotifications)
            {
                _tray.ShowAnomalyNotification(alert);
            }

            RefreshAlertsList(selectFirst: _selectedAlert == null);
            if (alert.Severity != AlertSeverity.Info)
                SetFooterStatus($"{alert.ProcessName} — {alert.TriggerReason}");
        });
    }

    private void UpdateHeaderAndKpis(MonitorTickSnapshot snap)
    {
        bool isEtw = snap.Mode == MonitoringMode.AdminEtw;
        ModeBadgeText.Text = isEtw ? LocalizationService.T("ModeAdminEtw") : LocalizationService.T("ModeStandard");
        ModeStatusDot.Fill = snap.IsPaused ? BrushDotIdle : isEtw ? BrushDotOk : BrushDotWarn;

        ModeSubText.Text = isEtw ? LocalizationService.T("ModeNoteEtw") : LocalizationService.T("ModeNoteStd");
        ElevateButton.Visibility = Win32ProcessApi.IsRunningAsAdministrator() ? Visibility.Collapsed : Visibility.Visible;

        KpiSpeedText.Text = FormatHelper.FormatSpeed(snap.TotalWriteBytesPerSec);
        KpiActiveProcsText.Text = LocalizationService.T("ActiveProcs", snap.ActiveProcessCount);
        KpiHourText.Text = FormatHelper.FormatBytes(snap.Last1HourTotalBytes);
        KpiTodayText.Text = FormatHelper.FormatBytes(snap.TodayTotalBytes);
        KpiAlertsText.Text = LocalizationService.T("KpiAlertsCount", snap.TodayAnomalyCount);
        KpiAlertsText.Foreground = snap.TodayAnomalyCount > 0 ? BrushDotCrit : BrushDotOk;

        NavAlertBadge.Visibility = snap.TodayAnomalyCount > 0 ? Visibility.Visible : Visibility.Collapsed;
        NavAlertBadgeText.Text = snap.TodayAnomalyCount.ToString();
        RefreshAiStatusUi();
    }

    private void RefreshAiStatusUi()
    {
        var ai = _coordinator.AiService;
        double kb = (ai.ModelSizeBytes > 0 ? ai.ModelSizeBytes : AiModelManager.ExpectedSizeBytes) / 1024.0;
        bool enabled = _coordinator.Config.EnableLocalAi;
        var selectedPref = _coordinator.Config.AiDevicePreference;

        AiModelSpecText.Text = LocalizationService.T(
            "AiModelSpecFmt",
            AiModelManager.ModelDisplayName,
            AiModelManager.ModelArchitecture,
            kb);

        string tier = ai.PredictBackendTier(selectedPref);
        string perfBase = tier switch
        {
            "DirectML-GPU" => LocalizationService.T("AiPerfGpu"),
            "DirectML-NPU" => LocalizationService.T("AiPerfNpu"),
            _ => LocalizationService.T("AiPerfCpu")
        };

        if (!enabled)
        {
            AiPerfEstimateText.Text = perfBase + "\n" + LocalizationService.T("AiPerfIdleSuffix");
        }
        else if (ai.IsLoaded && ai.TotalInferenceCount > 0)
        {
            AiPerfEstimateText.Text = perfBase + LocalizationService.T("AiPerfLiveSuffix", ai.AverageInferenceMs, ai.TotalInferenceCount);
        }
        else
        {
            AiPerfEstimateText.Text = perfBase;
        }

        AiDetectedHwText.Text = LocalizationService.T("AiDetectedHwFmt", ai.GetHardwareSummary());
        BtnDeleteAiModel.Visibility = ai.IsModelDownloaded ? Visibility.Visible : Visibility.Collapsed;

        if (_isConfiguringAi)
            return;

        if (!enabled)
        {
            if (!ai.IsModelDownloaded)
            {
                AiActiveBackendText.Text = LocalizationService.T("AiStatusNotDownloaded", kb);
                AiActiveBackendText.Foreground = BrushTextReason;
            }
            else
            {
                AiActiveBackendText.Text = LocalizationService.T("AiActiveDisabled");
                AiActiveBackendText.Foreground = BrushTextDim;
            }
            RailAiStatusText.Text = LocalizationService.T("RailAiOff");
            RailAiStatusText.Foreground = BrushTextDim;
            return;
        }

        if (!ai.IsLoaded)
        {
            AiActiveBackendText.Text = ai.IsModelDownloaded
                ? LocalizationService.T("AiActiveLoading")
                : LocalizationService.T("AiStatusNotDownloaded", kb);
            AiActiveBackendText.Foreground = BrushDotWarn;
            RailAiStatusText.Text = LocalizationService.T("RailAiActive", "...");
            RailAiStatusText.Foreground = BrushDotWarn;
            return;
        }

        AiActiveBackendText.Text = LocalizationService.T("AiActiveBackendFmt", ai.ActiveBackendDescription, kb);
        AiActiveBackendText.Foreground = BrushTextSignal;

        string shortLabel = ai.ActiveBackendCode switch
        {
            "DirectML-GPU" => $"GPU · {ShortenDeviceName(ai.ActiveDeviceName)}",
            "DirectML-NPU" => $"NPU · {ShortenDeviceName(ai.ActiveDeviceName)}",
            _ => "CPU"
        };
        RailAiStatusText.Text = LocalizationService.T("RailAiActive", shortLabel);
        RailAiStatusText.Foreground = BrushMint;
    }

    private static string ShortenDeviceName(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "DirectML";
        string s = name
            .Replace("NVIDIA GeForce ", "", StringComparison.OrdinalIgnoreCase)
            .Replace("AMD Radeon ", "Radeon ", StringComparison.OrdinalIgnoreCase)
            .Replace("Intel(R) ", "Intel ", StringComparison.OrdinalIgnoreCase)
            .Trim();
        return s.Length > 18 ? s[..18] : s;
    }

    private void UpdateSparkline(List<double> speedsMBps)
    {
        double width = SparklineCanvas.ActualWidth;
        double height = SparklineCanvas.ActualHeight;
        if (width <= 10 || height <= 8 || speedsMBps.Count < 2) return;

        double maxVal = Math.Max(2.0, speedsMBps.Max() * 1.15);
        SparklinePeakText.Text = LocalizationService.T("SparkPeak", speedsMBps.Max());

        var linePoints = new PointCollection();
        var areaPoints = new PointCollection { new System.Windows.Point(0, height) };

        double stepX = width / (speedsMBps.Count - 1);
        for (int i = 0; i < speedsMBps.Count; i++)
        {
            double x = i * stepX;
            double ratio = Math.Min(1.0, speedsMBps[i] / maxVal);
            double y = height - (ratio * (height - 4)) - 2;
            var pt = new System.Windows.Point(x, y);
            linePoints.Add(pt);
            areaPoints.Add(pt);
        }

        areaPoints.Add(new System.Windows.Point(width, height));
        SparklineLine.Points = linePoints;
        SparklineArea.Points = areaPoints;
    }

    private void RefreshProcessGrid(MonitorTickSnapshot snap)
    {
        string query = SearchBox.Text?.Trim() ?? string.Empty;
        bool hideZero = HideZeroSpeedCheck.IsChecked == true;

        IEnumerable<ProcessSnapshotView> filtered = snap.Processes;
        if (!string.IsNullOrEmpty(query))
        {
            filtered = filtered.Where(p =>
                p.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                p.ExecutablePath.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                p.TopFilePath.Contains(query, StringComparison.OrdinalIgnoreCase));
        }

        if (hideZero)
        {
            filtered = filtered.Where(p => p.WriteBytesPerSec > 0 || p.Last1MinBytes > 0);
        }

        filtered = SortComboBox.SelectedIndex switch
        {
            1 => filtered.OrderByDescending(p => p.Last1MinBytes).ThenByDescending(p => p.WriteBytesPerSec),
            2 => filtered.OrderByDescending(p => p.Last1HourBytes).ThenByDescending(p => p.TodayTotalBytes),
            3 => filtered.OrderByDescending(p => p.TodayTotalBytes).ThenByDescending(p => p.Last1HourBytes),
            _ => filtered.OrderByDescending(p => p.WriteBytesPerSec).ThenByDescending(p => p.Last1MinBytes).ThenByDescending(p => p.TodayTotalBytes)
        };

        var target = filtered.ToList();

        _isUpdatingGridSelection = true;
        try
        {
            // Publish the first scan as a single collection, then update existing rows in place.
            if (_processRows.Count == 0 && target.Count > 0)
            {
                _processRows = new ObservableCollection<ProcessRowModel>(target.Select(p => new ProcessRowModel(p)));
                ProcessGrid.ItemsSource = _processRows;
            }
            else
            {
                var keys = target.Select(p => p.ProcessKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
                for (int i = _processRows.Count - 1; i >= 0; i--)
                    if (!keys.Contains(_processRows[i].ProcessKey)) _processRows.RemoveAt(i);
            }
            for (int i = 0; i < target.Count; i++)
            {
                var snapItem = target[i];
                if (i < _processRows.Count)
                {
                    if (_processRows[i].ProcessKey.Equals(snapItem.ProcessKey, StringComparison.OrdinalIgnoreCase))
                    {
                        _processRows[i].UpdateFrom(snapItem);
                    }
                    else
                    {
                        // Check if it already exists further down and Move it instead of creating a new visual row
                        int existingIdx = -1;
                        for (int j = i + 1; j < _processRows.Count; j++)
                        {
                            if (_processRows[j].ProcessKey.Equals(snapItem.ProcessKey, StringComparison.OrdinalIgnoreCase))
                            {
                                existingIdx = j;
                                break;
                            }
                        }

                        if (existingIdx >= 0)
                        {
                            _processRows.Move(existingIdx, i);
                            _processRows[i].UpdateFrom(snapItem);
                        }
                        else
                        {
                            _processRows.Insert(i, new ProcessRowModel(snapItem));
                        }
                    }
                }
                else
                {
                    _processRows.Add(new ProcessRowModel(snapItem));
                }
            }

            if (!string.IsNullOrEmpty(_selectedProcessKey))
            {
                var match = _processRows.FirstOrDefault(r => r.ProcessKey.Equals(_selectedProcessKey, StringComparison.OrdinalIgnoreCase));
                if (match != null && !ReferenceEquals(ProcessGrid.SelectedItem, match))
                {
                    ProcessGrid.SelectedItem = match;
                }
            }
        }
        finally
        {
            _isUpdatingGridSelection = false;
        }
    }

    private void RefreshLeaderboard(MonitorTickSnapshot snap)
    {
        bool byToday = RankTodayRadio.IsChecked == true;
        var ranked = snap.Processes
            .Select(p => new
            {
                Proc = p,
                Vol = byToday ? p.TodayTotalBytes : p.Last1HourBytes
            })
            .Where(x => x.Vol > 0)
            .OrderByDescending(x => x.Vol)
            .Take(30)
            .ToList();

        long grandTotal = Math.Max(1, ranked.Sum(x => x.Vol));

        for (int i = 0; i < ranked.Count; i++)
        {
            var x = ranked[i];
            string pathHint = !string.IsNullOrEmpty(x.Proc.TopFilePath)
                ? x.Proc.TopFilePath
                : (!string.IsNullOrEmpty(x.Proc.ExecutablePath) ? x.Proc.ExecutablePath : LocalizationService.T("UnknownPath"));

            if (i < _leaderboardRows.Count)
            {
                _leaderboardRows[i].Update(i + 1, x.Proc.ProcessName, x.Vol, (x.Vol * 100.0) / grandTotal, x.Proc.AnomalyCountToday, pathHint);
            }
            else
            {
                var row = new LeaderboardRowModel();
                row.Update(i + 1, x.Proc.ProcessName, x.Vol, (x.Vol * 100.0) / grandTotal, x.Proc.AnomalyCountToday, pathHint);
                _leaderboardRows.Add(row);
            }
        }

        while (_leaderboardRows.Count > ranked.Count)
        {
            _leaderboardRows.RemoveAt(_leaderboardRows.Count - 1);
        }
    }

    private void UpdateSelectedInspector(MonitorTickSnapshot snap)
    {
        if (string.IsNullOrEmpty(_selectedProcessKey)) return;

        var proc = snap.Processes.FirstOrDefault(p => p.ProcessKey.Equals(_selectedProcessKey, StringComparison.OrdinalIgnoreCase));
        if (proc == null) return;

        RenderInspector(proc);
    }

    private ProcessSnapshotView? _displayedProcess;
    private long _displayedCreationTime;

    private void RenderInspector(ProcessSnapshotView proc)
    {
        _displayedProcess = proc;
        _displayedCreationTime = proc.IsRunning ? Win32ProcessApi.CreationTime(proc.Pid) : 0;
        InspectorEmptyHint.Visibility = Visibility.Collapsed;
        InspectorContentPanel.Visibility = Visibility.Visible;

        InspProcName.Text = proc.ProcessName;
        InspProcPid.Text = proc.IsRunning ? $" (PID {proc.Pid})" : $" ({LocalizationService.T("StateExited")})";
        InspProcPath.Text = string.IsNullOrEmpty(proc.ExecutablePath) ? LocalizationService.T("InspPathUnknown") : proc.ExecutablePath;
        InspProcMetrics.Text = LocalizationService.T("InspMetricsFmt", proc.SpeedDisplay, proc.Last1MinDisplay, proc.Last1HourDisplay, proc.TodayTotalDisplay);

        if (_coordinator.ActiveMode == MonitoringMode.AdminEtw)
            InspProcMetrics.Text += Environment.NewLine + LocalizationService.T("InferredFmt", FormatHelper.FormatBytes(proc.InferredBytes));

        bool isCritical = ProcessActionService.IsCriticalSystemProcess(proc.ProcessName);
        InspLowerIoBtn.IsEnabled = proc.IsRunning && !isCritical && proc.Pid > 4;
        InspSuspendBtn.Content = proc.IsSuspended ? LocalizationService.T("BtnResumeProc") : LocalizationService.T("BtnSuspend");
        InspSuspendBtn.IsEnabled = proc.IsRunning && !isCritical && proc.Pid > 4;
        InspKillBtn.IsEnabled = proc.IsRunning && !isCritical && proc.Pid > 4;
        InspOpenTargetBtn.IsEnabled = proc.TopFiles.Count > 0;

        // Local ONNX AI Behavior Verdict Card
        RenderInspectorAiCard(proc);

        // Only rebuild diagnosis / countermeasures controls when process, language, or top-file list actually changed!
        string aiDiagTag = _lastSelectedInspectorAi != null
            ? $"{_lastSelectedInspectorAi.PredictedClass}:{_lastSelectedInspectorAi.CanEscalate}:{(int)(_lastSelectedInspectorAi.Confidence * 10)}"
            : "none";
        string filesSig = $"{proc.ProcessKey}|{LocalizationService.CurrentLanguage}|{_coordinator.ActiveMode}|{string.Join(";", proc.TopFiles.Select(f => $"{f.FilePath}:{f.TotalBytes}:{f.RecentBytes}"))}";
        string diagSig = $"{proc.ProcessKey}|{proc.Pid}|{LocalizationService.CurrentLanguage}|{aiDiagTag}|{string.Join(";", proc.TopFiles.Select(f => f.FilePath))}";

        if (!string.Equals(diagSig, _lastInspectorDiagSig, StringComparison.Ordinal))
        {
            _lastInspectorDiagSig = diagSig;

            // On-demand Command Line & Hosted Windows Services inspection (zero background polling overhead!)
            if (proc.IsRunning && proc.Pid > 4)
            {
                string cmdLine = ProcessContextInspector.TryGetCommandLine(proc.Pid);
                var services = ProcessContextInspector.TryGetHostedServices(proc.Pid);

                if (services.Count > 0)
                {
                    InspProcServices.Text = LocalizationService.T("InspServicesLabel") + string.Join(", ", services);
                    InspProcServices.Visibility = Visibility.Visible;
                }
                else
                {
                    InspProcServices.Visibility = Visibility.Collapsed;
                }

                if (!string.IsNullOrWhiteSpace(cmdLine))
                {
                    InspProcCmdLine.Text = LocalizationService.T("InspCmdLineLabel") + (cmdLine.Length > 260 ? cmdLine[..260] + "…" : cmdLine);
                    InspProcCmdLine.Visibility = Visibility.Visible;
                }
                else
                {
                    InspProcCmdLine.Visibility = Visibility.Collapsed;
                }
            }
            else
            {
                InspProcServices.Visibility = Visibility.Collapsed;
                InspProcCmdLine.Visibility = Visibility.Collapsed;
            }

            var diag = DiagnosisEngine.Analyze(proc.ProcessName, proc.ExecutablePath, proc.TopFiles, _lastSelectedInspectorAi);
            InspDiagCategory.Text = diag.Category.ToUpperInvariant();
            InspDiagTitle.Text = diag.Title;
            InspDiagSummary.Text = diag.RootCauseSummary;

            InspSignalsPanel.Children.Clear();
            foreach (var sig in diag.PathSignals)
            {
                InspSignalsPanel.Children.Add(new TextBlock
                {
                    Text = sig,
                    Foreground = BrushTextSignal,
                    FontSize = 11.6,
                    FontWeight = FontWeights.SemiBold,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 4, 0, 0)
                });
            }

            InspCountermeasuresPanel.Children.Clear();
            for (int i = 0; i < diag.Countermeasures.Count; i++)
            {
                InspCountermeasuresPanel.Children.Add(new TextBlock
                {
                    Text = $"{i + 1}. {diag.Countermeasures[i]}",
                    Foreground = BrushTextBody,
                    FontSize = 12,
                    TextWrapping = TextWrapping.Wrap,
                    LineHeight = 19.5,
                    Margin = new Thickness(0, 0, 0, 6)
                });
            }
        }

        if (!string.Equals(filesSig, _lastInspectorFilesSig, StringComparison.Ordinal))
        {
            _lastInspectorFilesSig = filesSig;
            RenderTopFilesPanel(InspTopFilesPanel, proc.ProcessName, proc.TopFiles, _coordinator.ActiveMode == MonitoringMode.AdminEtw);
        }
    }

    private void RenderInspectorAiCard(ProcessSnapshotView proc)
    {
        if (!_coordinator.Config.EnableLocalAi || !_coordinator.AiService.IsLoaded)
        {
            InspAiCard.Visibility = Visibility.Collapsed;
            _lastSelectedInspectorAi = null;
            _lastInspectorAiSig = null;
            return;
        }

        string aiSig = $"{proc.ProcessKey}|{proc.Pid}|{LocalizationService.CurrentLanguage}|{_coordinator.AiService.ActiveBackendDescription}|{proc.Last1MinBytes / (512 * 1024)}|{proc.TodayTotalBytes / (10 * 1024 * 1024)}|{proc.TopFiles.Count}|{proc.TopFilePath}";
        AiAssessment? ai = proc.AiVerdict;

        if (string.Equals(aiSig, _lastInspectorAiSig, StringComparison.Ordinal) &&
            _lastSelectedInspectorAi != null &&
            (ai == null || (ai.IsUncertain == _lastSelectedInspectorAi.IsUncertain && ai.PredictedClass == _lastSelectedInspectorAi.PredictedClass && Math.Abs(ai.Confidence - _lastSelectedInspectorAi.Confidence) < 0.01f)))
        {
            InspAiCard.Visibility = Visibility.Visible;
            return;
        }

        ai ??= _coordinator.EvaluateProcessAiOnDemand(proc);
        if (ai == null)
        {
            InspAiCard.Visibility = Visibility.Collapsed;
            _lastSelectedInspectorAi = null;
            return;
        }

        _lastSelectedInspectorAi = ai;
        _lastInspectorAiSig = aiSig;
        InspAiCard.Visibility = Visibility.Visible;

        var accent = ai.IsUncertain ? BrushTextReason : ai.PredictedClass switch
        {
            AiBehaviorClass.SuspiciousMalicious => BrushDotCrit,
            AiBehaviorClass.AbnormalWear => BrushDotWarn,
            AiBehaviorClass.GameRequired or AiBehaviorClass.NormalInstall => BrushMint,
            _ => BrushTextReason
        };

        InspAiCard.BorderBrush = accent;
        InspAiClassText.Text = ai.IsUncertain ? LocalizationService.T("AiUncertain") : LocalizationService.T($"AiClass_{ai.PredictedClass}");
        InspAiClassText.Foreground = ai.PredictedClass is AiBehaviorClass.SuspiciousMalicious or AiBehaviorClass.AbnormalWear
            ? accent : BrushTextPath;
        InspAiConfText.Text = $"{ai.Confidence:0.00}";
        InspAiConfText.ToolTip = BehaviorPolicy.Text("模型分數 0–1，未經機率校準", "Model score 0–1, not a calibrated probability");
        InspAiConfText.Foreground = accent;
        InspAiBackendText.Text = $"{ShortenDeviceName(ai.ActiveBackend)} · {ai.InferenceMs:0.00} ms";

        string sigText = LocalizationService.T($"AiSig_{ai.SignatureTrust}");
        if (!string.IsNullOrWhiteSpace(ai.SignerName))
            sigText += $" ({ai.SignerName})";
        InspAiMetaText.Text = LocalizationService.T("InspAiMetaFmt", sigText, ai.HabitAnomalyScore * 100f);

        double modelKb = (_coordinator.AiService.ModelSizeBytes > 0 ? _coordinator.AiService.ModelSizeBytes : AiModelManager.ExpectedSizeBytes) / 1024.0;
        string footprintKey = _coordinator.AiService.ActiveBackendCode switch
        {
            "DirectML-GPU" => "InspAiFootprintGpu",
            "DirectML-NPU" => "InspAiFootprintNpu",
            _ => "InspAiFootprintCpu"
        };
        InspAiModelFootprintText.Text = LocalizationService.T(footprintKey, AiModelManager.ModelDisplayName, modelKb);

        InspAiBarsPanel.Children.Clear();
        for (int c = 0; c < 5 && c < ai.Probabilities.Length; c++)
        {
            var cls = (AiBehaviorClass)c;
            float p = ai.Probabilities[c];
            bool isTop = cls == ai.PredictedClass;

            var row = new Grid { Margin = new Thickness(0, 0, 0, 3) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(136) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(42) });

            var lbl = new TextBlock
            {
                Text = LocalizationService.T($"AiClass_{cls}"),
                FontSize = 10.5,
                Foreground = isTop ? BrushTextPath : BrushTextDim,
                FontWeight = isTop ? FontWeights.SemiBold : FontWeights.Normal,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(lbl, 0);
            row.Children.Add(lbl);

            var track = new Grid { Height = 5, Margin = new Thickness(6, 0, 6, 0), VerticalAlignment = VerticalAlignment.Center };
            track.Children.Add(new Border { Background = FreezeBrushArgb(26, 217, 236, 241), CornerRadius = new CornerRadius(1) });
            track.Children.Add(new Border
            {
                Background = isTop ? accent : BrushTextDim,
                CornerRadius = new CornerRadius(1),
                HorizontalAlignment = System.Windows.HorizontalAlignment.Left,
                Width = Math.Max(2, p * 110.0)
            });
            Grid.SetColumn(track, 1);
            row.Children.Add(track);

            var pct = new TextBlock
            {
                Text = $"{p * 100f:0}%",
                FontSize = 10.3,
                FontFamily = MonoFont,
                Foreground = isTop ? accent : BrushTextDim,
                HorizontalAlignment = System.Windows.HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(pct, 2);
            row.Children.Add(pct);

            InspAiBarsPanel.Children.Add(row);
        }
    }

    private void RenderTopFilesPanel(StackPanel container, string processName, List<FileWriteStat> files, bool isEtwMode)
    {
        container.Children.Clear();
        if (files.Count == 0)
        {
            container.Children.Add(new TextBlock
            {
                Text = isEtwMode ? LocalizationService.T("FilesNoneEtw") : LocalizationService.T("FilesNeedAdmin"),
                Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(127, 151, 161)),
                FontSize = 11.8,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 18
            });
            return;
        }

        WriteIntentClassifier.AnnotateFiles(processName, files);

        foreach (var f in files)
        {
            var badgeColors = GetIntentBadgeColors(f.IntentKind);
            var card = new Border
            {
                Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(80, 7, 19, 24)),
                BorderBrush = badgeColors.Border,
                BorderThickness = new Thickness(2, 0, 0, 0),
                Padding = new Thickness(9, 6, 6, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };

            var row = new StackPanel();
            var header = new WrapPanel { Margin = new Thickness(0, 0, 0, 2) };

            var tag = new Border
            {
                Background = badgeColors.Bg,
                BorderBrush = badgeColors.Border,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(2),
                Padding = new Thickness(5, 1, 5, 1),
                Margin = new Thickness(0, 0, 7, 2)
            };
            tag.Child = new TextBlock
            {
                Text = f.IntentLabel,
                Foreground = badgeColors.Fg,
                FontSize = 10.5,
                FontWeight = FontWeights.SemiBold
            };
            header.Children.Add(tag);

            header.Children.Add(new TextBlock
            {
                Text = LocalizationService.T("FileWritesFmt", FormatHelper.FormatBytes(f.TotalBytes), f.WriteCount),
                Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(185, 217, 193)),
                FontFamily = new System.Windows.Media.FontFamily("Consolas"),
                FontSize = 11.2,
                VerticalAlignment = VerticalAlignment.Center
            });
            row.Children.Add(header);

            row.Children.Add(new TextBlock
            {
                Text = f.FilePath,
                Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(230, 236, 238)),
                FontSize = 11.3,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 1, 0, 2)
            });

            if (!string.IsNullOrWhiteSpace(f.IntentReason))
            {
                row.Children.Add(new TextBlock
                {
                    Text = f.IntentReason,
                    Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(143, 169, 178)),
                    FontSize = 11.0,
                    TextWrapping = TextWrapping.Wrap
                });
            }

            card.Child = row;
            container.Children.Add(card);
        }
    }

    private static readonly (SolidColorBrush Bg, SolidColorBrush Border, SolidColorBrush Fg) BadgeRed = (
        FreezeBrushArgb(48, 242, 63, 67), FreezeBrushArgb(160, 242, 63, 67), FreezeBrush(252, 165, 165));
    private static readonly (SolidColorBrush Bg, SolidColorBrush Border, SolidColorBrush Fg) BadgeAmber = (
        FreezeBrushArgb(44, 240, 178, 50), FreezeBrushArgb(150, 240, 178, 50), FreezeBrush(253, 224, 130));
    private static readonly (SolidColorBrush Bg, SolidColorBrush Border, SolidColorBrush Fg) BadgeGreen = (
        FreezeBrushArgb(40, 35, 165, 90), FreezeBrushArgb(145, 35, 165, 90), FreezeBrush(185, 217, 193));
    private static readonly (SolidColorBrush Bg, SolidColorBrush Border, SolidColorBrush Fg) BadgeSlate = (
        FreezeBrushArgb(32, 174, 191, 199), FreezeBrushArgb(95, 174, 191, 199), FreezeBrush(174, 191, 199));

    private static (SolidColorBrush Bg, SolidColorBrush Border, SolidColorBrush Fg) GetIntentBadgeColors(WriteIntentKind kind) => kind switch
    {
        WriteIntentKind.CrashDump or WriteIntentKind.MemorySwap or WriteIntentKind.ReplayBuffer => BadgeRed,
        WriteIntentKind.LogOrTelemetry or WriteIntentKind.DatabaseOrState or WriteIntentKind.AiWorkspaceOrPlugin => BadgeAmber,
        WriteIntentKind.InstallerOrUpdate or WriteIntentKind.UserDownloadOrMedia => BadgeGreen,
        _ => BadgeSlate
    };

    private void RefreshAlertsList(bool selectFirst = false)
    {
        var alerts = _coordinator.GetRecentAlerts()
            .Select(a => new AlertListItemView { Alert = a })
            .ToList();

        AlertsListBox.ItemsSource = alerts;
        if (selectFirst && alerts.Count > 0)
        {
            AlertsListBox.SelectedIndex = 0;
        }
    }

    private void RenderSelectedAlert(AnomalyAlert alert)
    {
        _selectedAlert = alert;
        AlertDetailEmptyHint.Visibility = Visibility.Collapsed;
        AlertDetailPanel.Visibility = Visibility.Visible;

        // Re-analyze in active UI language for live localized countermeasures
        var diag = DiagnosisEngine.Analyze(alert.ProcessName, alert.ExecutablePath, alert.TopFiles, alert.AiVerdict);

        AlertDetailTitle.Text = $"{alert.ProcessName} — {FormatHelper.FormatAnomalyType(alert.AnomalyType)}";
        AlertDetailMeta.Text =
            $"{alert.Timestamp:yyyy-MM-dd HH:mm:ss}  |  PID {alert.Pid}\n" +
            $"{alert.TriggerReason}\n" +
            $"{alert.CurrentSpeedMBps:0.0} MB/s  |  1m {alert.Last1MinMB:0.0} MB  |  1h {alert.Last1HourMB:0.0} MB  |  {LocalizationService.T("ColToday")} {alert.TodayTotalMB:0.0} MB";

        AlertDiagTitle.Text = $"[{diag.Category}] {diag.Title}";
        AlertDiagSummary.Text = diag.RootCauseSummary;

        AlertCountermeasuresPanel.Children.Clear();
        for (int i = 0; i < diag.Countermeasures.Count; i++)
        {
            AlertCountermeasuresPanel.Children.Add(new TextBlock
            {
                Text = $"{i + 1}. {diag.Countermeasures[i]}",
                Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(196, 209, 215)),
                FontSize = 12.2,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 20,
                Margin = new Thickness(0, 0, 0, 6)
            });
        }

        RenderTopFilesPanel(AlertTopFilesPanel, alert.ProcessName, alert.TopFiles, true);
    }

    private void LoadSettingsIntoUi()
    {
        _isLoadingSettings = true;
        try
        {
            var cfg = _coordinator.Config;
            CfgBurstSpeedBox.Text = cfg.BurstSpeedMBps.ToString("0.#");
            CfgBurstSecBox.Text = cfg.BurstDurationSeconds.ToString();
            CfgBurstMinBox.Text = cfg.BurstPerMinuteMB.ToString("0.#");
            CfgHourMBBox.Text = cfg.StealthHourlyMB.ToString("0.#");
            CfgDailyGBBox.Text = cfg.StealthDailyGB.ToString("0.##");
            CfgTrickleMBBox.Text = cfg.SustainedTrickleMBPerMin.ToString("0.#");
            CfgTrickleMinBox.Text = cfg.SustainedTrickleMinutes.ToString();
            CfgCooldownBox.Text = cfg.AlertCooldownMinutes.ToString();

            CfgSmartFilterCheck.IsChecked = cfg.EnableSmartFilter;
            CfgRoutineCheck.IsChecked = cfg.RecordRoutineWarningsOnly;
            CfgOnlySsdCheck.IsChecked = cfg.OnlyMonitorSsd;
            CfgEnableAiCheck.IsChecked = cfg.EnableLocalAi && _coordinator.AiService.IsModelDownloaded;
            CfgAiDeviceComboBox.SelectedIndex = cfg.AiDevicePreference switch
            {
                AiExecutionDevice.GpuPreferred => 1,
                AiExecutionDevice.NpuPreferred => 2,
                AiExecutionDevice.CpuOnly => 3,
                _ => 0
            };
            CfgAiDeviceComboBox.IsEnabled = true;
            CfgNotifyCheck.IsChecked = cfg.EnableNotifications;
            CfgTrayCloseCheck.IsChecked = cfg.MinimizeToTrayOnClose;
            CfgStartMinCheck.IsChecked = cfg.StartMinimized;
            CfgAutoStartCheck.IsChecked = Win32ProcessApi.IsAutoStartEnabled();
            CfgElevatedAutoStartCheck.IsChecked = Win32ProcessApi.IsElevatedTaskAutoStartEnabled();
            CfgCheckUpdateStartupCheck.IsChecked = cfg.CheckUpdatesOnStartup;

            CfgUseBgCheck.IsChecked = cfg.UseBackgroundImage;
            CfgSoftwareRenderingCheck.IsChecked = cfg.UseSoftwareRendering;
            CfgBlurSlider.Value = Math.Clamp(cfg.BackgroundBlurRadius, 0, 20);
            CfgScrimSlider.Value = Math.Clamp(cfg.BackgroundScrimOpacity, 0.35, 0.95);
            CfgBlurValueText.Text = $"{CfgBlurSlider.Value:0} px";
            CfgScrimValueText.Text = $"{CfgScrimSlider.Value * 100:0}%";

            RefreshWhitelistUi();
        }
        finally
        {
            _isLoadingSettings = false;
        }
    }

    private void RefreshWhitelistUi()
    {
        WhitelistBox.ItemsSource = null;
        WhitelistBox.ItemsSource = _coordinator.Config.Whitelist.OrderBy(x => x).ToList();
    }

    private ProcessSnapshotView? GetSelectedProcess()
    {
        if (string.IsNullOrEmpty(_selectedProcessKey) || _latestSnapshot == null) return null;
        return _latestSnapshot.Processes.FirstOrDefault(p => p.ProcessKey.Equals(_selectedProcessKey, StringComparison.OrdinalIgnoreCase));
    }

    private void SetFooterStatus(string message)
    {
        StatusFooterText.Text = message;
    }

    // --- Navigation & Appearance Handlers ---

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (ViewMonitor == null) return;
        if (sender == NavMonitor) SwitchSection(0);
        else if (sender == NavAlerts) SwitchSection(1);
        else if (sender == NavLeaderboard) SwitchSection(2);
        else if (sender == NavHealth) SwitchSection(3);
        else if (sender == NavSettings) SwitchSection(4);
    }

    private void RenderingMode_Changed(object sender, RoutedEventArgs e)
    {
        if (_isLoadingSettings) return;
        _coordinator.Config.UseSoftwareRendering = CfgSoftwareRenderingCheck.IsChecked == true;
        ApplyRenderingMode();
        _coordinator.UpdateConfig(_coordinator.Config);
    }

    private async void AiSetting_Changed(object sender, RoutedEventArgs e)
    {
        if (_isLoadingSettings || _isConfiguringAi || CfgEnableAiCheck == null || CfgAiDeviceComboBox == null) return;

        bool enabled = CfgEnableAiCheck.IsChecked == true;
        var pref = CfgAiDeviceComboBox.SelectedIndex switch
        {
            1 => AiExecutionDevice.GpuPreferred,
            2 => AiExecutionDevice.NpuPreferred,
            3 => AiExecutionDevice.CpuOnly,
            _ => AiExecutionDevice.Auto
        };

        // If user only changed device selector while AI is OFF, just preview performance & save preference without downloading!
        if (!enabled && sender == CfgAiDeviceComboBox)
        {
            _coordinator.Config.AiDevicePreference = pref;
            _coordinator.UpdateConfig(_coordinator.Config);
            RefreshAiStatusUi();
            return;
        }

        _isConfiguringAi = true;
        CfgEnableAiCheck.IsEnabled = false;
        CfgAiDeviceComboBox.IsEnabled = false;
        BtnDeleteAiModel.IsEnabled = false;

        try
        {
            if (enabled)
            {
                bool needsDownload = !_coordinator.AiService.IsModelDownloaded;
                AiActiveBackendText.Text = needsDownload
                    ? LocalizationService.T("AiStatusDownloading", AiModelManager.ModelFileName, 0)
                    : LocalizationService.T("AiActiveLoading");
                AiActiveBackendText.Foreground = BrushDotWarn;
            }

            var progress = new Progress<int>(pct =>
            {
                string msg = LocalizationService.T("AiStatusDownloading", AiModelManager.ModelFileName, pct);
                AiActiveBackendText.Text = msg;
                AiActiveBackendText.Foreground = BrushDotWarn;
                SetFooterStatus(msg);
            });

            var (ok, err) = await _coordinator.ConfigureAiWithDownloadAsync(enabled, pref, progress);
            if (enabled && !ok)
            {
                _isLoadingSettings = true;
                CfgEnableAiCheck.IsChecked = false;
                _isLoadingSettings = false;

                string failMsg = LocalizationService.T("AiStatusDownloadFailed", err ?? "Unknown error");
                AiActiveBackendText.Text = failMsg;
                AiActiveBackendText.Foreground = BrushDotCrit;
                SetFooterStatus(failMsg);
                return;
            }

            _lastInspectorAiSig = null;
            _lastInspectorDiagSig = null;
            string statusLabel = enabled ? _coordinator.AiService.ActiveBackendDescription : LocalizationService.T("RailAiOff");
            SetFooterStatus(LocalizationService.T("StatusAiSwitched", statusLabel));
        }
        finally
        {
            _isConfiguringAi = false;
            CfgEnableAiCheck.IsEnabled = true;
            CfgAiDeviceComboBox.IsEnabled = true;
            BtnDeleteAiModel.IsEnabled = true;
            RefreshAiStatusUi();
            if (_latestSnapshot != null && _currentSectionIndex == 0)
                UpdateSelectedInspector(_latestSnapshot);
        }
    }

    private void DeleteAiModel_Click(object sender, RoutedEventArgs e)
    {
        if (_isConfiguringAi) return;
        _coordinator.DeleteLocalAiModel();
        _isLoadingSettings = true;
        CfgEnableAiCheck.IsChecked = false;
        _isLoadingSettings = false;
        _lastInspectorAiSig = null;
        _lastInspectorDiagSig = null;
        RefreshAiStatusUi();
        if (_latestSnapshot != null && _currentSectionIndex == 0)
            UpdateSelectedInspector(_latestSnapshot);
        SetFooterStatus(LocalizationService.T("StatusAiModelDeleted"));
    }

    private void BgControl_Changed(object sender, RoutedEventArgs e)
    {
        if (_isLoadingSettings) return;
        _coordinator.Config.UseBackgroundImage = CfgUseBgCheck.IsChecked == true;
        ApplyBackgroundAppearance();
        _coordinator.UpdateConfig(_coordinator.Config);
    }

    private void BgSlider_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        if (_isLoadingSettings || CfgBlurValueText == null || CfgScrimValueText == null) return;
        _coordinator.Config.BackgroundBlurRadius = Math.Round(CfgBlurSlider.Value, 1);
        _coordinator.Config.BackgroundScrimOpacity = Math.Round(CfgScrimSlider.Value, 2);
        CfgBlurValueText.Text = $"{CfgBlurSlider.Value:0} px";
        CfgScrimValueText.Text = $"{CfgScrimSlider.Value * 100:0}%";
        BackdropImage.SetBlur(_coordinator.Config.BackgroundBlurRadius);
        ApplyScrim();
    }

    private void ChooseBackground_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = LocalizationService.T("BtnChooseBg"),
            Filter = "Images (*.jpg;*.jpeg;*.png;*.bmp;*.webp)|*.jpg;*.jpeg;*.png;*.bmp;*.webp|All Files (*.*)|*.*"
        };

        if (dialog.ShowDialog() == true)
        {
            _coordinator.Config.CustomBackgroundPath = dialog.FileName;
            _coordinator.Config.UseBackgroundImage = true;
            _isLoadingSettings = true;
            CfgUseBgCheck.IsChecked = true;
            _isLoadingSettings = false;
            bool loaded = ApplyBackgroundAppearance();
            _coordinator.UpdateConfig(_coordinator.Config);
            SetFooterStatus(loaded ? LocalizationService.T("StatusBgApplied", Path.GetFileName(dialog.FileName))
                                   : LocalizationService.T("BgLoadFailed"));
        }
    }

    private void ResetBackground_Click(object sender, RoutedEventArgs e)
    {
        _coordinator.Config.CustomBackgroundPath = string.Empty;
        _coordinator.Config.UseBackgroundImage = true;
        _coordinator.Config.BackgroundBlurRadius = 5.0;
        _coordinator.Config.BackgroundScrimOpacity = 0.78;

        _isLoadingSettings = true;
        CfgUseBgCheck.IsChecked = true;
        CfgBlurSlider.Value = 5.0;
        CfgScrimSlider.Value = 0.78;
        CfgBlurValueText.Text = "5 px";
        CfgScrimValueText.Text = "78%";
        _isLoadingSettings = false;

        ApplyBackgroundAppearance();
        _coordinator.UpdateConfig(_coordinator.Config);
        SetFooterStatus(LocalizationService.T("StatusBgReset"));
    }

    // --- Event Handlers ---

    private void ElevateButton_Click(object sender, RoutedEventArgs e) => RequestElevation();
    private void PauseButton_Click(object sender, RoutedEventArgs e) => TogglePause();

    private void TestNotificationButton_Click(object sender, RoutedEventArgs e)
    {
        _tray.ShowInfoNotification(
            LocalizationService.T("TrayTestTitle"),
            LocalizationService.T("TrayTestBody"));
        SetFooterStatus(LocalizationService.T("StatusTestSent"));
    }

    private void ExitButton_Click(object sender, RoutedEventArgs e)
    {
        _allowClose = true;
        _exitAppAction();
    }

    private void SparklineCanvas_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (_latestSnapshot != null)
            UpdateSparkline(_latestSnapshot.SpeedHistoryMBps);
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        SearchPlaceholder.Visibility = string.IsNullOrEmpty(SearchBox.Text) ? Visibility.Visible : Visibility.Collapsed;
        if (_latestSnapshot != null) RefreshProcessGrid(_latestSnapshot);
    }

    private void SortComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_latestSnapshot != null) RefreshProcessGrid(_latestSnapshot);
    }

    private void FilterCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (_latestSnapshot != null) RefreshProcessGrid(_latestSnapshot);
    }

    private void ProcessGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isUpdatingGridSelection) return;
        if (ProcessGrid.SelectedItem is ProcessRowModel row)
        {
            _selectedProcessKey = row.ProcessKey;
            RenderInspector(row.Source);
        }
    }

    private void InspOpenExe_Click(object sender, RoutedEventArgs e)
    {
        var proc = GetSelectedProcess();
        if (proc == null) return;
        SetFooterStatus(ProcessActionService.OpenProcessLocation(proc.ExecutablePath).Message);
    }

    private void InspOpenTarget_Click(object sender, RoutedEventArgs e)
    {
        var proc = GetSelectedProcess();
        if (proc == null) return;
        SetFooterStatus(ProcessActionService.OpenTargetFileOrFolder(proc.TopFilePath).Message);
    }

    private void InspSuspend_Click(object sender, RoutedEventArgs e)
    {
        var proc = _displayedProcess;
        long created = _displayedCreationTime;
        if (proc == null) return;
        var res = Win32ProcessApi.Apply(proc, created, proc.IsSuspended ? Win32ProcessApi.Operation.Resume : Win32ProcessApi.Operation.Suspend);
        if (res.Success)
            _coordinator.MarkSuspended(proc.ProcessKey, !proc.IsSuspended);
        SetFooterStatus(res.Message);
    }

    private void InspKill_Click(object sender, RoutedEventArgs e)
    {
        var proc = _displayedProcess;
        long created = _displayedCreationTime;
        if (proc == null) return;

        var confirm = System.Windows.MessageBox.Show(
            LocalizationService.T("MsgKillBody", proc.ProcessName, proc.Pid),
            LocalizationService.T("MsgKillTitle"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning, MessageBoxResult.No);

        if (confirm != MessageBoxResult.Yes) return;
        SetFooterStatus(Win32ProcessApi.Apply(proc, created, Win32ProcessApi.Operation.Terminate).Message);
    }

    private void InspSnooze_Click(object sender, RoutedEventArgs e)
    {
        var proc = GetSelectedProcess();
        if (proc == null) return;
        _coordinator.SnoozeProcess(proc.ProcessName, TimeSpan.FromHours(1));
        SetFooterStatus(LocalizationService.T("StatusSnoozed", proc.ProcessName));
    }

    private void InspWhitelist_Click(object sender, RoutedEventArgs e)
    {
        var proc = GetSelectedProcess();
        if (proc == null) return;
        OpenTrustMenu(InspWhitelistBtn, proc.ProcessName, null);
    }

    private void OpenTrustMenu(System.Windows.Controls.Button anchor, string name, AnomalyAlert? alert)
    {
        string T(string zh, string en) => BehaviorPolicy.Text(zh, en);
        var h = _coordinator.HabitSummary(name);
        var menu = new System.Windows.Controls.ContextMenu { PlacementTarget = anchor,
            Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom };
        void Item(string label, Action? click = null)
        {
            var item = new System.Windows.Controls.MenuItem { Header = label, IsEnabled = click != null };
            if (click != null) item.Click += (_, _) => click();
            menu.Items.Add(item);
        }
        void Change(string action)
        {
            bool ok = _coordinator.UpdateHabit(name, action, alert);
            RefreshWhitelistUi();
            SetFooterStatus(name + " · " + (ok ? T("已更新行為設定", "Behavior settings updated") :
                T("缺少近期路徑或程式已變更，未套用回饋", "Missing path or changed executable. Feedback not applied.")));
        }
        Item($"{name} · {h.Days}/14 {T("樣本日", "sample days")} · {h.Rules} {T("回饋規則", "rules")}");
        Item(T($"日均 {h.Daily:N0} MB · 小時基準 {h.Hourly:N0} MB", $"Daily mean {h.Daily:N0} MB · Hourly baseline {h.Hourly:N0} MB"));
        if (h.Until > DateTime.UtcNow) Item(T("更新觀察至 ", "Observing until ") + h.Until.ToLocalTime().ToString("g"));
        if (h.Frozen) Item(T("今日暫停學習", "Learning paused today"));
        if (_coordinator.Config.Whitelist.Any(w => w.Equals(name, StringComparison.OrdinalIgnoreCase)))
            Item(T("目前完全忽略，開啟智慧信任可取代", "Fully excluded. Enable smart trust to replace."));
        menu.Items.Add(new System.Windows.Controls.Separator());
        Item(h.Trusted ? T("取消智慧信任", "Remove smart trust") : T("智慧信任（滿 7 天後依行為判斷）", "Smart trust after 7 sample days"),
            () => Change(h.Trusted ? "remove" : "trust"));
        if (alert != null)
        {
            if (alert.ImageStamp != 0 && alert.BehaviorKey.Length > 0)
            {
                Item(T("此類寫入正常", "Expected behavior"), () => Change("normal"));
                Item(T("正在安裝或更新", "Installing or updating"), () => Change("install"));
                Item(T("此類寫入異常", "Flag as abnormal"), () => Change("abnormal"));
                Item(T("移除此類回饋", "Clear this feedback"), () => Change("clear"));
            }
            else Item(T("無可辨識的行為樣本", "No identifiable behavior sample"));
        }
        Item(T("恢復通知", "Resume notifications"), () =>
        {
            _coordinator.SnoozeProcess(name, TimeSpan.Zero);
            SetFooterStatus(name + " · " + T("已恢復通知", "Notifications resumed"));
        });
        foreach (int hours in new[] { 1, 24, 168 })
        {
            string duration = hours == 168 ? T("7 天", "7 days") : $"{hours} h";
            Item(T("暫停通知 ", "Snooze ") + duration, () =>
            {
                _coordinator.SnoozeProcess(name, TimeSpan.FromHours(hours));
                SetFooterStatus(name + " · " + T("已暫停通知 ", "Snoozed ") + duration);
            });
        }
        Item(T("重設學習、信任與回饋…", "Reset learning, trust and feedback…"), () =>
        {
            if (System.Windows.MessageBox.Show(this, T("清除此程式的基準、智慧信任及回饋？", "Clear baseline, smart trust and feedback?"),
                name, MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes)
                Change("reset");
        });
        menu.IsOpen = true;
    }

    private void InspCopyReport_Click(object sender, RoutedEventArgs e)
    {
        var proc = GetSelectedProcess();
        if (proc == null) return;

        var diag = DiagnosisEngine.Analyze(proc.ProcessName, proc.ExecutablePath, proc.TopFiles, _lastSelectedInspectorAi);
        string report = ProcessActionService.BuildDiagnosticReport(
            proc.ProcessName, proc.Pid, proc.ExecutablePath,
            proc.WriteBytesPerSec, proc.Last1MinBytes, proc.Last1HourBytes, proc.TodayTotalBytes,
            proc.TopFiles, diag, _coordinator.ActiveMode, _lastSelectedInspectorAi);

        System.Windows.Clipboard.SetText(report);
        SetFooterStatus(LocalizationService.T("StatusCopied"));
    }

    private void AlertsListBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (AlertsListBox.SelectedItem is AlertListItemView item)
        {
            RenderSelectedAlert(item.Alert);
        }
    }

    private void ClearAlerts_Click(object sender, RoutedEventArgs e)
    {
        _coordinator.ClearAlerts();
        _selectedAlert = null;
        AlertDetailPanel.Visibility = Visibility.Collapsed;
        AlertDetailEmptyHint.Visibility = Visibility.Visible;
        RefreshAlertsList();
        SetFooterStatus(LocalizationService.T("StatusClearedAlerts"));
    }

    private void AlertOpenExe_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedAlert == null) return;
        SetFooterStatus(ProcessActionService.OpenProcessLocation(_selectedAlert.ExecutablePath).Message);
    }

    private void AlertOpenTarget_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedAlert == null) return;
        SetFooterStatus(ProcessActionService.OpenTargetFileOrFolder(_selectedAlert.TopFiles.FirstOrDefault()?.FilePath).Message);
    }

    private void AlertWhitelist_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedAlert == null) return;
        OpenTrustMenu(AlertWhitelistBtn, _selectedAlert.ProcessName, _selectedAlert);
    }

    private void AlertCopyReport_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedAlert == null) return;
        var diag = DiagnosisEngine.Analyze(_selectedAlert.ProcessName, _selectedAlert.ExecutablePath, _selectedAlert.TopFiles, _selectedAlert.AiVerdict);
        string report = ProcessActionService.BuildDiagnosticReport(
            _selectedAlert.ProcessName, _selectedAlert.Pid, _selectedAlert.ExecutablePath,
            _selectedAlert.CurrentSpeedMBps * 1024 * 1024,
            (long)(_selectedAlert.Last1MinMB * 1024 * 1024),
            (long)(_selectedAlert.Last1HourMB * 1024 * 1024),
            (long)(_selectedAlert.TodayTotalMB * 1024 * 1024),
            _selectedAlert.TopFiles, diag, _coordinator.ActiveMode, _selectedAlert.AiVerdict);

        System.Windows.Clipboard.SetText(report);
        SetFooterStatus(LocalizationService.T("StatusCopied"));
    }

    private void LeaderboardScope_Changed(object sender, RoutedEventArgs e)
    {
        if (_latestSnapshot != null) RefreshLeaderboard(_latestSnapshot);
    }

    private void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        if (!double.TryParse(CfgBurstSpeedBox.Text, out double burstSpeed) || burstSpeed <= 0 ||
            !int.TryParse(CfgBurstSecBox.Text, out int burstSec) || burstSec < 2 ||
            !double.TryParse(CfgBurstMinBox.Text, out double burstMin) || burstMin <= 0 ||
            !double.TryParse(CfgHourMBBox.Text, out double hourMB) || hourMB <= 0 ||
            !double.TryParse(CfgDailyGBBox.Text, out double dailyGB) || dailyGB <= 0 ||
            !double.TryParse(CfgTrickleMBBox.Text, out double trickleMB) || trickleMB <= 0 ||
            !int.TryParse(CfgTrickleMinBox.Text, out int trickleMin) || trickleMin < 1 ||
            !int.TryParse(CfgCooldownBox.Text, out int cooldown) || cooldown < 1)
        {
            System.Windows.MessageBox.Show(
                LocalizationService.T("MsgSettingsInvalidBody"),
                LocalizationService.T("MsgSettingsInvalidTitle"),
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        var cfg = _coordinator.Config;
        cfg.BurstSpeedMBps = burstSpeed;
        cfg.BurstDurationSeconds = burstSec;
        cfg.BurstPerMinuteMB = burstMin;
        cfg.StealthHourlyMB = hourMB;
        cfg.StealthDailyGB = dailyGB;
        cfg.SustainedTrickleMBPerMin = trickleMB;
        cfg.SustainedTrickleMinutes = trickleMin;
        cfg.AlertCooldownMinutes = cooldown;
        cfg.EnableSmartFilter = CfgSmartFilterCheck.IsChecked == true;
        cfg.RecordRoutineWarningsOnly = CfgRoutineCheck.IsChecked == true;
        cfg.OnlyMonitorSsd = CfgOnlySsdCheck.IsChecked == true;
        cfg.EnableLocalAi = CfgEnableAiCheck.IsChecked == true && _coordinator.AiService.IsModelDownloaded;
        cfg.AiDevicePreference = CfgAiDeviceComboBox.SelectedIndex switch
        {
            1 => AiExecutionDevice.GpuPreferred,
            2 => AiExecutionDevice.NpuPreferred,
            3 => AiExecutionDevice.CpuOnly,
            _ => AiExecutionDevice.Auto
        };
        cfg.EnableNotifications = CfgNotifyCheck.IsChecked == true;
        cfg.MinimizeToTrayOnClose = CfgTrayCloseCheck.IsChecked == true;
        cfg.StartMinimized = CfgStartMinCheck.IsChecked == true;
        cfg.StartWithWindows = CfgAutoStartCheck.IsChecked == true;
        cfg.StartElevatedTask = CfgElevatedAutoStartCheck.IsChecked == true;
        cfg.CheckUpdatesOnStartup = CfgCheckUpdateStartupCheck.IsChecked == true;
        cfg.UseBackgroundImage = CfgUseBgCheck.IsChecked == true;
        cfg.BackgroundBlurRadius = Math.Round(CfgBlurSlider.Value, 1);
        cfg.BackgroundScrimOpacity = Math.Round(CfgScrimSlider.Value, 2);
        cfg.Language = LocalizationService.CurrentLanguage;

        _coordinator.UpdateConfig(cfg);

        string autoStartMsg;
        if (cfg.StartElevatedTask)
        {
            var elevRes = Win32ProcessApi.SetElevatedTaskAutoStart(true);
            autoStartMsg = elevRes.Message;
            if (!elevRes.Success)
            {
                _isLoadingSettings = true;
                CfgElevatedAutoStartCheck.IsChecked = false;
                _isLoadingSettings = false;
                cfg.StartElevatedTask = false;
                _coordinator.UpdateConfig(cfg);
            }
        }
        else
        {
            if (Win32ProcessApi.IsElevatedTaskAutoStartEnabled())
                Win32ProcessApi.SetElevatedTaskAutoStart(false);
            var autoStartRes = Win32ProcessApi.SetAutoStart(cfg.StartWithWindows);
            autoStartMsg = autoStartRes.Message;
        }

        SetFooterStatus(LocalizationService.T("StatusSaved", autoStartMsg));
    }

    private void OpenDataFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{_storage.DataDirectory}\"",
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            SetFooterStatus(ex.Message);
        }
    }

    private void AddWhitelist_Click(object sender, RoutedEventArgs e)
    {
        string name = NewWhitelistBox.Text?.Trim() ?? string.Empty;
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            name = name[..^4];

        if (string.IsNullOrWhiteSpace(name)) return;

        if (System.Windows.MessageBox.Show(this, BehaviorPolicy.Text("完全忽略此程序？即使更新後異常或大量寫入也不會通知。", "Ignore all alerts, including extreme writes and changes after updates?"),
            name, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        _coordinator.UpdateHabit(name, "remove");
        _coordinator.AddToWhitelist(name);
        NewWhitelistBox.Clear();
        RefreshWhitelistUi();
        SetFooterStatus(LocalizationService.T("StatusWhitelisted", name));
    }

    private void RemoveWhitelist_Click(object sender, RoutedEventArgs e)
    {
        if (WhitelistBox.SelectedItem is string name)
        {
            if (name.Equals("SSDGuard", StringComparison.OrdinalIgnoreCase)) return;
            _coordinator.RemoveFromWhitelist(name);
            RefreshWhitelistUi();
            SetFooterStatus(LocalizationService.T("StatusRemovedWhitelist", name));
        }
    }

    // --- Check for Updates Handlers ---

    private void RefreshUpdateStatusText()
    {
        if (_latestUpdateResult == null)
        {
            UpdateStatusText.Text = LocalizationService.T("UpdateUpToDate", UpdateService.GetCurrentVersionString());
            UpdateStatusText.Foreground = BrushTextReason;
            BtnInstallUpdate.Visibility = Visibility.Collapsed;
            return;
        }

        if (!_latestUpdateResult.Success)
        {
            UpdateStatusText.Text = LocalizationService.T("UpdateFailed", _latestUpdateResult.ErrorMessage ?? "Network error");
            UpdateStatusText.Foreground = BrushDotWarn;
            BtnInstallUpdate.Visibility = Visibility.Collapsed;
        }
        else if (_latestUpdateResult.HasUpdate)
        {
            UpdateStatusText.Text = LocalizationService.T("UpdateAvailable", _latestUpdateResult.LatestVersion, _latestUpdateResult.CurrentVersion);
            UpdateStatusText.Foreground = BrushTextSignal;
            BtnInstallUpdate.Visibility = !string.IsNullOrWhiteSpace(_latestUpdateResult.InstallerDownloadUrl)
                ? Visibility.Visible
                : Visibility.Collapsed;
            CheckUpdateRailButton.Content = LocalizationService.T("BtnCheckUpdateNew");
            CheckUpdateRailButton.Foreground = BrushTextSignal;
        }
        else
        {
            UpdateStatusText.Text = LocalizationService.T("UpdateUpToDate", _latestUpdateResult.CurrentVersion);
            UpdateStatusText.Foreground = BrushMint;
            BtnInstallUpdate.Visibility = Visibility.Collapsed;
            CheckUpdateRailButton.Content = LocalizationService.T("BtnCheckUpdate");
        }
    }

    private async Task RunUpdateCheckAsync(bool userInitiated)
    {
        if (_isCheckingUpdate) return;
        _isCheckingUpdate = true;
        BtnCheckUpdateNow.IsEnabled = false;
        CheckUpdateRailButton.IsEnabled = false;

        if (userInitiated)
        {
            UpdateStatusText.Text = LocalizationService.T("UpdateChecking");
            UpdateStatusText.Foreground = BrushTextBody;
            SetFooterStatus(LocalizationService.T("UpdateChecking"));
        }

        try
        {
            var result = await UpdateService.CheckForUpdatesAsync();
            _latestUpdateResult = result;
            RefreshUpdateStatusText();

            if (!result.Success)
            {
                if (userInitiated)
                    SetFooterStatus(LocalizationService.T("UpdateFailed", result.ErrorMessage ?? ""));
                return;
            }

            if (result.HasUpdate)
            {
                string msg = LocalizationService.T("UpdateAvailable", result.LatestVersion, result.CurrentVersion);
                SetFooterStatus(msg);

                if (!userInitiated)
                {
                    if (_coordinator.Config.EnableNotifications)
                    {
                        _tray.ShowInfoNotification(
                            LocalizationService.T("TrayUpdateTitle", result.LatestVersion),
                            LocalizationService.T("TrayUpdateBody"));
                    }
                }
                else if (!string.IsNullOrWhiteSpace(result.InstallerDownloadUrl))
                {
                    var confirm = System.Windows.MessageBox.Show(
                        LocalizationService.T("MsgUpdateReadyBody", result.LatestVersion, result.CurrentVersion),
                        LocalizationService.T("MsgUpdateReadyTitle", result.LatestVersion),
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Information);

                    if (confirm == MessageBoxResult.Yes)
                    {
                        await DownloadAndInstallLatestAsync();
                    }
                }
            }
            else if (userInitiated)
            {
                SetFooterStatus(LocalizationService.T("UpdateUpToDate", result.CurrentVersion));
            }
        }
        finally
        {
            _isCheckingUpdate = false;
            BtnCheckUpdateNow.IsEnabled = true;
            CheckUpdateRailButton.IsEnabled = true;
        }
    }

    private async Task DownloadAndInstallLatestAsync()
    {
        if (_latestUpdateResult == null || !_latestUpdateResult.HasUpdate) return;

        BtnInstallUpdate.IsEnabled = false;
        BtnCheckUpdateNow.IsEnabled = false;

        var progress = new Progress<int>(pct =>
        {
            string text = LocalizationService.T("BtnDownloadingUpdate", pct);
            BtnInstallUpdate.Content = text;
            SetFooterStatus(text);
        });

        var (ok, localPath, error) = await UpdateService.DownloadInstallerAsync(_latestUpdateResult, progress);
        if (!ok || string.IsNullOrEmpty(localPath))
        {
            BtnInstallUpdate.Content = LocalizationService.T("BtnInstallUpdate");
            BtnInstallUpdate.IsEnabled = true;
            BtnCheckUpdateNow.IsEnabled = true;
            SetFooterStatus(LocalizationService.T("UpdateFailed", error ?? "Download failed"));
            return;
        }

        if (UpdateService.LaunchInstallerForUpgrade(localPath))
        {
            // Exit immediately so Inno Setup never hits locked DLLs during upgrade!
            _allowClose = true;
            _exitAppAction();
        }
        else
        {
            BtnInstallUpdate.Content = LocalizationService.T("BtnInstallUpdate");
            BtnInstallUpdate.IsEnabled = true;
            BtnCheckUpdateNow.IsEnabled = true;
        }
    }

    private void CheckUpdateRail_Click(object sender, RoutedEventArgs e)
    {
        SwitchSection(4);
        _ = RunUpdateCheckAsync(userInitiated: true);
    }

    private void InspLowerIo_Click(object sender, RoutedEventArgs e)
    {
        var proc = _displayedProcess;
        long created = _displayedCreationTime;
        if (proc == null) return;
        var res = Win32ProcessApi.Apply(proc, created, Win32ProcessApi.Operation.LowerIo);
        SetFooterStatus(res.Message);
    }

    private void RefreshSmart_Click(object sender, RoutedEventArgs e)
    {
        _ = RefreshHealthAndTrendAsync(forceTopologyRefresh: true);
    }

    private async Task RefreshHealthAndTrendAsync(bool forceTopologyRefresh)
    {
        BtnRefreshSmart.IsEnabled = false;
        try
        {
            var disks = await Task.Run(() => SmartHealthService.QueryAllDisks(forceTopologyRefresh));
            var dailyHistory = _coordinator.GetDailyHistoryWithToday();
            RenderSmartDrives(disks, dailyHistory);
            RenderDailyTrendBars(dailyHistory);
        }
        finally
        {
            BtnRefreshSmart.IsEnabled = true;
        }
    }

    private void RenderSmartDrives(List<DiskHealthSnapshot> disks, Dictionary<string, long> dailyHistory)
    {
        SmartDrivesPanel.Children.Clear();

        double avgDailyBytes = dailyHistory.Count > 0 ? dailyHistory.Values.Average() : 0;
        double avgDailyTB = avgDailyBytes / 1_000_000_000_000.0;

        foreach (var d in disks)
        {
            var card = new Border
            {
                Background = BrushFileCardBg,
                BorderBrush = d.HasCriticalWarning ? BrushDotCrit : d.IsSsd ? BrushMint : BrushTextDim,
                BorderThickness = new Thickness(2, 0, 0, 0),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(0, 0, 0, 10)
            };

            var stack = new StackPanel();

            // Header: Model + MediaBadge + Drive letters
            var topGrid = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var titleTb = new TextBlock
            {
                Text = $"#{d.DiskNumber}  {d.Model}",
                FontSize = 13.2,
                FontWeight = FontWeights.SemiBold,
                Foreground = BrushTextPath,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(titleTb, 0);
            topGrid.Children.Add(titleTb);

            var badge = new Border
            {
                Background = d.IsSsd ? BadgeGreen.Bg : BadgeSlate.Bg,
                BorderBrush = d.IsSsd ? BadgeGreen.Border : BadgeSlate.Border,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(2),
                Padding = new Thickness(6, 1, 6, 1),
                Margin = new Thickness(8, 0, 0, 0)
            };
            badge.Child = new TextBlock
            {
                Text = $"{d.MediaBadge}  ({d.DriveLettersText})",
                FontSize = 10.5,
                FontFamily = MonoFont,
                Foreground = d.IsSsd ? BadgeGreen.Fg : BadgeSlate.Fg
            };
            Grid.SetColumn(badge, 1);
            topGrid.Children.Add(badge);
            stack.Children.Add(topGrid);

            if (d.TotalCapacityBytes > 0)
            {
                stack.Children.Add(new TextBlock
                {
                    Text = $"{FormatHelper.FormatBytes(d.FreeSpaceBytes)} free / {FormatHelper.FormatBytes(d.TotalCapacityBytes)}",
                    FontSize = 11.2,
                    FontFamily = MonoFont,
                    Foreground = BrushTextReason,
                    Margin = new Thickness(0, 0, 0, 6)
                });
            }

            if (d.SmartAvailable)
            {
                // Health percentage bar
                if (d.RemainingHealthPercent.HasValue)
                {
                    int pct = d.RemainingHealthPercent.Value;
                    var healthBrush = pct >= 70 ? BrushMint : pct >= 30 ? BrushDotWarn : BrushDotCrit;

                    var barHeader = new Grid { Margin = new Thickness(0, 0, 0, 4) };
                    barHeader.Children.Add(new TextBlock
                    {
                        Text = LocalizationService.T("SmartHealthPct"),
                        FontSize = 11.2,
                        Foreground = BrushTextBody
                    });
                    barHeader.Children.Add(new TextBlock
                    {
                        Text = $"{pct}%",
                        FontSize = 12,
                        FontFamily = MonoFont,
                        FontWeight = FontWeights.SemiBold,
                        Foreground = healthBrush,
                        HorizontalAlignment = System.Windows.HorizontalAlignment.Right
                    });
                    stack.Children.Add(barHeader);

                    var barTrack = new Grid { Height = 6, Margin = new Thickness(0, 0, 0, 8) };
                    barTrack.Children.Add(new Border { Background = FreezeBrushArgb(34, 217, 236, 241), CornerRadius = new CornerRadius(1) });
                    barTrack.Children.Add(new Border
                    {
                        Background = healthBrush,
                        CornerRadius = new CornerRadius(1),
                        HorizontalAlignment = System.Windows.HorizontalAlignment.Left,
                        Width = Math.Max(4, pct * 3.2)
                    });
                    stack.Children.Add(barTrack);
                }

                // Metrics grid (Temp / TBW / PowerOn / Spare)
                var metrics = new WrapPanel();
                if (d.TemperatureC.HasValue)
                    AddSmartMetricChip(metrics, LocalizationService.T("SmartTemp"), $"{d.TemperatureC}°C", d.TemperatureC >= 70 ? BrushDotCrit : d.TemperatureC >= 58 ? BrushDotWarn : BrushTextSignal);
                if (d.TotalWrittenTB.HasValue)
                    AddSmartMetricChip(metrics, LocalizationService.T("SmartTbw"), $"{d.TotalWrittenTB:0.00} TB", BrushMint);
                if (d.PowerOnHours.HasValue)
                    AddSmartMetricChip(metrics, LocalizationService.T("SmartPowerOn"), $"{d.PowerOnHours:N0} h", BrushTextBody);
                if (d.AvailableSparePercent.HasValue)
                    AddSmartMetricChip(metrics, LocalizationService.T("SmartSpare"), $"{d.AvailableSparePercent}%", BrushTextBody);
                stack.Children.Add(metrics);

                // Rough life estimate if we have both written TB, used % > 0, and recent daily average > 0
                if (d.RemainingHealthPercent.HasValue && d.TotalWrittenTB.HasValue &&
                    d.RemainingHealthPercent.Value < 100 && d.TotalWrittenTB.Value > 1.0 && avgDailyTB > 0.0005)
                {
                    int usedPct = 100 - d.RemainingHealthPercent.Value;
                    double estTotalTbw = d.TotalWrittenTB.Value * (100.0 / usedPct);
                    double remainingTB = Math.Max(0, estTotalTbw - d.TotalWrittenTB.Value);
                    double estYears = Math.Min(99.9, remainingTB / (avgDailyTB * 365.0));
                    stack.Children.Add(new TextBlock
                    {
                        Text = LocalizationService.T("SmartEstYears", estYears),
                        FontSize = 11.2,
                        Foreground = BrushTextSignal,
                        Margin = new Thickness(0, 6, 0, 0)
                    });
                }
            }
            else if (!string.IsNullOrWhiteSpace(d.SmartNote))
            {
                stack.Children.Add(new TextBlock
                {
                    Text = d.SmartNote,
                    FontSize = 11.2,
                    Foreground = BrushTextDim,
                    TextWrapping = TextWrapping.Wrap
                });
            }

            card.Child = stack;
            SmartDrivesPanel.Children.Add(card);
        }
    }

    private static void AddSmartMetricChip(WrapPanel panel, string label, string value, System.Windows.Media.Brush valBrush)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 0, 18, 4) };
        sp.Children.Add(new TextBlock { Text = label, FontSize = 10, Foreground = BrushTextDim });
        sp.Children.Add(new TextBlock { Text = value, FontSize = 13, FontFamily = MonoFont, FontWeight = FontWeights.SemiBold, Foreground = valBrush });
        panel.Children.Add(sp);
    }

    private void RenderDailyTrendBars(Dictionary<string, long> dailyHistory)
    {
        DailyTrendBarsPanel.Children.Clear();
        var ordered = dailyHistory
            .OrderByDescending(kv => kv.Key)
            .Take(30)
            .ToList();

        if (ordered.Count == 0)
        {
            TrendSummaryText.Text = LocalizationService.T("TrendEmpty");
            return;
        }

        long maxBytes = Math.Max(1, ordered.Max(kv => kv.Value));
        long avgBytes = (long)ordered.Average(kv => kv.Value);
        TrendSummaryText.Text = LocalizationService.T("TrendAvgFmt", FormatHelper.FormatBytes(avgBytes), FormatHelper.FormatBytes(maxBytes));

        foreach (var kv in ordered)
        {
            double ratio = (double)kv.Value / maxBytes;
            bool isSpike = avgBytes > 0 && kv.Value >= avgBytes * 1.8 && kv.Value >= 5L * 1024 * 1024 * 1024;
            var barBrush = isSpike ? BrushDotWarn : BrushMint;

            var row = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(86) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(86) });

            var dateTb = new TextBlock
            {
                Text = kv.Key,
                FontSize = 11.5,
                FontFamily = MonoFont,
                Foreground = BrushTextReason,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(dateTb, 0);
            row.Children.Add(dateTb);

            var barHost = new Grid { Height = 10, Margin = new Thickness(8, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center };
            barHost.Children.Add(new Border { Background = FreezeBrushArgb(28, 217, 236, 241), CornerRadius = new CornerRadius(1) });
            barHost.Children.Add(new Border
            {
                Background = barBrush,
                CornerRadius = new CornerRadius(1),
                HorizontalAlignment = System.Windows.HorizontalAlignment.Left,
                Width = Math.Max(4, ratio * 300.0)
            });
            Grid.SetColumn(barHost, 1);
            row.Children.Add(barHost);

            var volTb = new TextBlock
            {
                Text = FormatHelper.FormatBytes(kv.Value),
                FontSize = 11.5,
                FontFamily = MonoFont,
                Foreground = isSpike ? BrushDotWarn : BrushTextSignal,
                HorizontalAlignment = System.Windows.HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(volTb, 2);
            row.Children.Add(volTb);

            DailyTrendBarsPanel.Children.Add(row);
        }
    }

    private void CheckUpdateNow_Click(object sender, RoutedEventArgs e)
    {
        _ = RunUpdateCheckAsync(userInitiated: true);
    }

    private void InstallUpdate_Click(object sender, RoutedEventArgs e)
    {
        _ = DownloadAndInstallLatestAsync();
    }

    private void OpenReleasePage_Click(object sender, RoutedEventArgs e)
    {
        UpdateService.OpenReleasesPage(_latestUpdateResult?.ReleaseUrl);
    }
}
