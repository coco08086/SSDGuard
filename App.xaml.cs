using System;
using System.Linq;
using System.Threading;
using System.Windows;
using SSDGuard.Native;
using SSDGuard.Services;

namespace SSDGuard;

public partial class App : System.Windows.Application
{
    private const string MutexName = "Global\\SSDGuard_SingleInstance_Mutex_v1";
    private Mutex? _singleInstanceMutex;
    private StorageService? _storage;
    private MonitorCoordinator? _coordinator;
    private TrayIconService? _tray;
    private MainWindow? _mainWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        if (e.Args.Any(a => a.Equals("--selftest", StringComparison.OrdinalIgnoreCase)))
        {
            int code = SelfTestRunner.Run();
            Shutdown(code);
            return;
        }

        bool isElevatedRestart = e.Args.Any(a => a.Equals("--elevated-restart", StringComparison.OrdinalIgnoreCase));
        bool startMinimizedArg = e.Args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));

        // Wait briefly for previous instance to release mutex during elevated restart
        bool createdNew = false;
        for (int attempt = 0; attempt < (isElevatedRestart ? 15 : 1); attempt++)
        {
            _singleInstanceMutex = new Mutex(true, MutexName, out createdNew);
            if (createdNew) break;
            _singleInstanceMutex.Dispose();
            _singleInstanceMutex = null;
            if (isElevatedRestart) Thread.Sleep(200);
        }

        if (!createdNew)
        {
            System.Windows.MessageBox.Show(
                "SSDGuard 已經在背景執行中！請點擊右下角系統匣的盾牌圖示開啟主視窗。",
                "SSDGuard",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            Shutdown();
            return;
        }

        // Ensure ETW session is always cleaned up on unhandled exception
        AppDomain.CurrentDomain.UnhandledException += (_, _) => CleanupServices();
        DispatcherUnhandledException += (_, args) =>
        {
            System.Diagnostics.Debug.WriteLine(args.Exception);
            args.Handled = true;
        };

        _storage = new StorageService();
        _coordinator = new MonitorCoordinator(_storage);
        LocalizationService.SetLanguage(_coordinator.Config.Language);
        bool isAdmin = Win32ProcessApi.IsRunningAsAdministrator();
        _tray = new TrayIconService(isAdmin);

        _mainWindow = new MainWindow(_coordinator, _storage, _tray, ExitApplication);

        _tray.OpenRequested += () => Dispatcher.Invoke(() => _mainWindow.ShowAndActivate(0));
        _tray.OpenAlertsRequested += () => Dispatcher.Invoke(() => _mainWindow.ShowAndActivate(1));
        _tray.TogglePauseRequested += () => Dispatcher.Invoke(() => _mainWindow.TogglePause());
        _tray.ElevateRequested += () => Dispatcher.Invoke(() => _mainWindow.RequestElevation());
        _tray.CheckUpdateRequested += () => Dispatcher.Invoke(() => _mainWindow.OpenAndCheckForUpdates());
        _tray.ExitRequested += () => Dispatcher.Invoke(ExitApplication);

        _coordinator.Start();

        bool shouldStartMinimized = startMinimizedArg || _coordinator.Config.StartMinimized;
        if (!shouldStartMinimized)
        {
            _mainWindow.Show();
        }
        else
        {
            _tray.ShowInfoNotification(
                "SSDGuard 已於背景常駐監控",
                isAdmin
                    ? "已啟用管理員深度模式 (ETW)，正在即時監控 SSD 寫入與檔案路徑。"
                    : "已啟用一般模式，正在即時監控各程式 SSD 寫入量。");
        }
    }

    private void ExitApplication()
    {
        CleanupServices();
        Shutdown();
    }

    private void CleanupServices()
    {
        try { _coordinator?.Dispose(); } catch { }
        try { _tray?.Dispose(); } catch { }
        try
        {
            _singleInstanceMutex?.ReleaseMutex();
            _singleInstanceMutex?.Dispose();
        }
        catch { }
        _singleInstanceMutex = null;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        CleanupServices();
        base.OnExit(e);
    }
}
