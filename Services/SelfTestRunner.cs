using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using SSDGuard.Models;
using SSDGuard.Native;
using SSDGuard.Utils;
using SSDGuard.Services;

namespace SSDGuard.Services;

/// <summary>
/// Headless self-test suite invoked via `SSDGuard.exe --selftest` to verify core monitoring,
/// anomaly detection, diagnosis engine, and device path normalization.
/// </summary>
public static class SelfTestRunner
{
    public static int Run()
    {
        var results = new List<(string Name, bool Passed, string Detail)>();

        void CheckDelta(string name, (long, long) actual, (long, long) expected) =>
            results.Add(("Standard IO " + name, actual == expected, $"expected {expected}, got {actual}"));

        CheckDelta("initial baseline", StandardIoMonitor.CalculateDelta(0, 90, 500, 5, null), default);
        CheckDelta("new writer", StandardIoMonitor.CalculateDelta(100, 110, 500, 5, null), (500, 5));
        CheckDelta("late discovery", StandardIoMonitor.CalculateDelta(100, 90, 500, 5, null), default);
        CheckDelta("unknown start", StandardIoMonitor.CalculateDelta(100, 0, 500, 5, null), default);
        CheckDelta("same PID replacement", StandardIoMonitor.CalculateDelta(100, 110, 500, 5, (80, 900, 9)), (500, 5));
        CheckDelta("next sample", StandardIoMonitor.CalculateDelta(120, 110, 620, 7, (110, 500, 5)), (120, 2));

        // 1. StandardIoMonitor real process polling + real disk write delta detection
        try
        {
            var mon = new StandardIoMonitor();
            var first = mon.PollDeltas();
            string tmp = Path.Combine(Path.GetTempPath(), $"ssdguard_selftest_{Guid.NewGuid():N}.bin");
            try
            {
                byte[] payload = new byte[2 * 1024 * 1024]; // 2 MB write
                new Random(42).NextBytes(payload);
                File.WriteAllBytes(tmp, payload);

                var second = mon.PollDeltas();
                int myPid = Environment.ProcessId;
                var selfDelta = second.FirstOrDefault(d => d.Pid == myPid);
                bool ok = first.Count >= 1 && selfDelta.DeltaBytes >= 2 * 1024 * 1024;
                results.Add(("StandardIoMonitor", ok,
                    $"processes={second.Count}, selfWriteDelta={selfDelta.DeltaBytes} bytes"));
            }
            finally
            {
                if (File.Exists(tmp)) File.Delete(tmp);
            }
        }
        catch (Exception ex)
        {
            results.Add(("StandardIoMonitor", false, ex.Message));
        }

        // 2. AnomalyDetector Burst + Cooldown + Escalation + Whitelist
        try
        {
            var detector = new AnomalyDetector();
            var cfg = new AppConfig
            {
                BurstSpeedMBps = 10,
                BurstDurationSeconds = 4,
                BurstPerMinuteMB = 100,
                StealthHourlyMB = 500,
                StealthDailyGB = 2.0,
                AlertCooldownMinutes = 15
            };

            var tracker = new ProcessWriteTracker("nordvpn-service", 12345)
            {
                ExecutablePath = @"C:\Program Files\NordVPN\nordvpn-service.exe",
                WriteBytesPerSec = 25 * 1024 * 1024,
                Last1MinBytes = 50 * 1024 * 1024,
                TodayTotalBytes = 50 * 1024 * 1024
            };
            tracker.WrittenFiles[@"C:\ProgramData\NordVPN\Logs\app.log"] = new FileWriteStat
            {
                FilePath = @"C:\ProgramData\NordVPN\Logs\app.log",
                TotalBytes = 50 * 1024 * 1024,
                WriteCount = 1200,
                LastWriteTime = DateTime.Now
            };

            var a1 = detector.Evaluate(tracker, cfg, 2); // 2s < 4s => null
            var a2 = detector.Evaluate(tracker, cfg, 2); // 4s >= 4s => ALERT!
            var a3 = detector.Evaluate(tracker, cfg, 2); // cooldown => null

            // Stealth hourly alert test
            var stealthTracker = new ProcessWriteTracker("NVDisplay.Container", 2222)
            {
                WriteBytesPerSec = 200 * 1024, // only 200 KB/s
                Last1MinBytes = 12 * 1024 * 1024,
                Last1HourBytes = 600L * 1024 * 1024, // > 500 MB/hour!
                TodayTotalBytes = 600L * 1024 * 1024
            };
            var aStealth = detector.Evaluate(stealthTracker, cfg, 2);

            // Whitelist test
            cfg.Whitelist.Add("steam");
            var steamTracker = new ProcessWriteTracker("steam", 3333)
            {
                WriteBytesPerSec = 100 * 1024 * 1024,
                Last1MinBytes = 500L * 1024 * 1024
            };
            var aSteam = detector.Evaluate(steamTracker, cfg, 10);

            bool ok = a1 == null &&
                      a2 != null && a2.AnomalyType == AnomalyType.BurstSpeed &&
                      a3 == null &&
                      aStealth != null && aStealth.AnomalyType == AnomalyType.StealthHourly &&
                      aSteam == null;

            results.Add(("AnomalyDetector", ok,
                $"burst={a2?.AnomalyType}, stealth={aStealth?.AnomalyType}, cooldownBlocked={a3 == null}, whitelistBlocked={aSteam == null}"));
        }
        catch (Exception ex)
        {
            results.Add(("AnomalyDetector", false, ex.Message));
        }

        // 3. DiagnosisEngine knowledge base + path heuristics
        try
        {
            var nordDiag = DiagnosisEngine.Analyze("nordvpn-service", @"C:\Program Files\NordVPN\nordvpn-service.exe",
                new List<FileWriteStat> { new() { FilePath = @"C:\ProgramData\NordVPN\Logs\diag.log", TotalBytes = 100_000_000 } });
            var nvDiag = DiagnosisEngine.Analyze("NVDisplay.Container", @"C:\Windows\System32\DriverStore\nv.exe", new List<FileWriteStat>());
            var amdDiag = DiagnosisEngine.Analyze("RadeonSoftware", @"C:\Program Files\AMD\CNext\RadeonSoftware.exe", new List<FileWriteStat>());
            var agyDiag = DiagnosisEngine.Analyze("node", @"C:\Program Files\nodejs\node.exe",
                new List<FileWriteStat> { new() { FilePath = @"C:\Users\u\.gemini\antigravity\state.sqlite-wal", TotalBytes = 50_000_000 } });
            var sysDiag = DiagnosisEngine.Analyze("System", "",
                new List<FileWriteStat> { new() { FilePath = @"C:\pagefile.sys", TotalBytes = 500_000_000 } });

            bool ok = nordDiag.Category.Contains("VPN") && nordDiag.PathSignals.Count > 0 &&
                      nvDiag.Category.Contains("NVIDIA") &&
                      amdDiag.Category.Contains("AMD") &&
                      agyDiag.Category.Contains("IDE") && agyDiag.PathSignals.Count > 0 &&
                      sysDiag.IsCriticalSystemProcess && sysDiag.PathSignals.Any(s => s.Contains("pagefile"));

            results.Add(("DiagnosisEngine", ok,
                $"Nord={nordDiag.Category}, NV={nvDiag.Category}, AMD={amdDiag.Category}, AGY={agyDiag.Category}, SysSignals={sysDiag.PathSignals.Count}"));
        }
        catch (Exception ex)
        {
            results.Add(("DiagnosisEngine", false, ex.Message));
        }

        // 4. DevicePathMapper normalization
        try
        {
            string norm = DevicePathMapper.NormalizePath(@"C:\Windows\System32\test.log");
            bool ok = norm == @"C:\Windows\System32\test.log";
            results.Add(("DevicePathMapper", ok, $"normalized={norm}"));
        }
        catch (Exception ex)
        {
            results.Add(("DevicePathMapper", false, ex.Message));
        }

        // 5. Multi-language LocalizationService + DiagnosisEngine check across all 6 languages
        try
        {
            var langSamples = new List<string>();
            bool allLangOk = true;
            foreach (var lang in LocalizationService.SupportedLanguages)
            {
                LocalizationService.SetLanguage(lang.Code);
                string nav = LocalizationService.T("NavMonitor");
                var diag = DiagnosisEngine.Analyze("nordvpn-service", "", new List<FileWriteStat>());
                if (string.IsNullOrWhiteSpace(nav) || nav == "NavMonitor" || string.IsNullOrWhiteSpace(diag.Title))
                    allLangOk = false;
                langSamples.Add($"{lang.Code}={nav}");
            }
            LocalizationService.SetLanguage("zh-TW");
            results.Add(("Localization", allLangOk && LocalizationService.SupportedLanguages.Count == 6,
                string.Join(", ", langSamples)));
        }
        catch (Exception ex)
        {
            results.Add(("Localization", false, ex.Message));
        }

        // 6. Smart WriteIntentClassifier (suppresses setup/updater & routine System flush, catches real log flood & heavy pagefile swap)
        try
        {
            var detector = new AnomalyDetector();
            var cfg = new AppConfig { EnableSmartFilter = true, BurstPerMinuteMB = 150, StealthDailyGB = 2.0 };

            // Case A: updater writing 550 MB => suppressed!
            var updater = new ProcessWriteTracker("updater", 9001) { WriteBytesPerSec = 200 * 1024 * 1024, Last1MinBytes = 550L * 1024 * 1024 };
            updater.WrittenFiles[@"C:\Users\u\AppData\Local\Programs\App\app.exe"] = new FileWriteStat { FilePath = @"C:\Users\u\AppData\Local\Programs\App\app.exe", TotalBytes = 550L * 1024 * 1024 };
            var aUpdater = detector.Evaluate(updater, cfg, 2);

            // Case B: System routine 3 GB cache flush (even with a .gemini file in cache) => suppressed & System diag!
            var sysRoutine = new ProcessWriteTracker("System", 4) { WriteBytesPerSec = 1024, TodayTotalBytes = 3L * 1024 * 1024 * 1024 };
            sysRoutine.WrittenFiles[@"C:\$LogFile"] = new FileWriteStat { FilePath = @"C:\$LogFile", TotalBytes = 2500L * 1024 * 1024 };
            sysRoutine.WrittenFiles[@"C:\Users\u\.gemini\tmp.dat"] = new FileWriteStat { FilePath = @"C:\Users\u\.gemini\tmp.dat", TotalBytes = 10L * 1024 * 1024 };
            var aSysRoutine = detector.Evaluate(sysRoutine, cfg, 2);
            var sysDiagCheck = DiagnosisEngine.Analyze("System", "", sysRoutine.GetTopFiles(5));

            // Case C: System heavy pagefile.sys swap (800 MB) => MUST ALERT!
            var sysSwap = new ProcessWriteTracker("System", 4) { WriteBytesPerSec = 1024, TodayTotalBytes = 3L * 1024 * 1024 * 1024 };
            sysSwap.WrittenFiles[@"C:\pagefile.sys"] = new FileWriteStat { FilePath = @"C:\pagefile.sys", TotalBytes = 800L * 1024 * 1024 };
            var aSysSwap = detector.Evaluate(sysSwap, cfg, 2);

            // Case D: nordsec-threatprotection-service writing 180 MB logs => MUST ALERT!
            var nord = new ProcessWriteTracker("nordsec-threatprotection-service", 9002) { WriteBytesPerSec = 1024, Last1MinBytes = 180L * 1024 * 1024 };
            nord.WrittenFiles[@"C:\ProgramData\NordVPN\Logs\threat.log"] = new FileWriteStat { FilePath = @"C:\ProgramData\NordVPN\Logs\threat.log", TotalBytes = 180L * 1024 * 1024 };
            var aNord = detector.Evaluate(nord, cfg, 2);

            bool ok = aUpdater == null &&
                      aSysRoutine == null &&
                      sysDiagCheck.Category.Contains("系統核心") &&
                      aSysSwap != null &&
                      aNord != null;

            results.Add(("SmartWriteIntent", ok,
                $"updaterSuppressed={aUpdater == null}, sysRoutineSuppressed={aSysRoutine == null}, sysCat={sysDiagCheck.Category}, sysSwapAlert={aSysSwap != null}, nordAlert={aNord != null}"));
        }
        catch (Exception ex)
        {
            results.Add(("SmartWriteIntent", false, ex.Message));
        }

        // 7. UpdateService semantic version comparison
        try
        {
            bool newer = UpdateService.IsNewerVersion("v1.5.0", "1.4.0");
            bool same = !UpdateService.IsNewerVersion("v1.4.0", "1.4.0");
            bool older = !UpdateService.IsNewerVersion("v1.3.1", "1.4.0");
            string cur = UpdateService.GetCurrentVersionString();
            bool ok = newer && same && older && !string.IsNullOrWhiteSpace(cur);
            results.Add(("UpdateService", ok, $"current=v{cur}, newerCheck={newer}, sameCheck={same}, olderCheck={older}"));
        }
        catch (Exception ex)
        {
            results.Add(("UpdateService", false, ex.Message));
        }

        try
        {
            TestNotificationPolicy(results);
        }
        catch (Exception ex)
        {
            results.Add(("NotificationPolicy", false, ex.Message));
        }

        try
        {
            TestBackdrop(results);
        }
        catch (Exception ex)
        {
            results.Add(("Backdrop", false, ex.ToString()));
        }

        try
        {
            TestDiskTopology(results);
        }
        catch (Exception ex)
        {
            results.Add(("DiskTopology", false, ex.ToString()));
        }

        try
        {
            TestFalsePositiveRegressions(results);
        }
        catch (Exception ex)
        {
            results.Add(("FalsePositiveRegressions", false, ex.ToString()));
        }

        try
        {
            TestGatekeeperInvariants(results);
        }
        catch (Exception ex)
        {
            results.Add(("GatekeeperInvariants", false, ex.ToString()));
        }

        try
        {
            TestDiagnosisCoverage(results);
        }
        catch (Exception ex)
        {
            results.Add(("DIAG-01", false, ex.ToString()));
        }

        try
        {
            TestLocalAiPipeline(results);
        }
        catch (Exception ex)
        {
            results.Add(("AI-SUITE", false, ex.ToString()));
        }

        // Read-only validation using the current process. Never dispatch a process action.
        using (var current = Process.GetCurrentProcess())
        {
            long created = Win32ProcessApi.CreationTime(current.Id);
            long sampled = DateTime.UtcNow.ToFileTimeUtc();
            bool Match(long time, string? path = null, string? name = null, long? cutoff = null, bool running = true)
                => Win32ProcessApi.MatchesIdentity(current.Handle, new ProcessSnapshotView
                {
                    Pid = current.Id,
                    IsRunning = running,
                    SampleStarted = cutoff ?? sampled,
                    ProcessName = name ?? current.ProcessName,
                    ExecutablePath = path ?? Environment.ProcessPath ?? string.Empty
                }, time);

            results.Add(("Identity.Valid", Match(created), "current image"));
            results.Add(("Identity.RecycledPid", !Match(created - 1), "different creation time"));
            results.Add(("Identity.NewerThanSample", !Match(created, cutoff: created - 1), "stale snapshot"));
            results.Add(("Identity.Path", !Match(created, path: "another.exe"), "different path"));
            results.Add(("Identity.Name", !Match(created, name: "other"), "different name"));
            results.Add(("Identity.Exited", !Match(created, running: false), "inactive"));
            results.Add(("Identity.Unknown", !Match(0), "missing time"));
        }

        string logPath = Path.Combine(Path.GetTempPath(), "ssdguard_selftest_result.txt");
        using var sw = new StreamWriter(logPath, false, System.Text.Encoding.UTF8);
        bool allPassed = true;
        foreach (var (name, passed, detail) in results)
        {
            string line = $"[{(passed ? "PASS" : "FAIL")}] {name}: {detail}";
            sw.WriteLine(line);
            if (!passed) allPassed = false;
        }
        return allPassed ? 0 : 1;
    }

    private static void TestBackdrop(List<(string Name, bool Passed, string Detail)> results)
    {
        // A sharp vertical boundary makes tiling, incorrect cropping and ineffective blur visible.
        const int w = 320, h = 180;
        var pixels = new int[w * h];
        for (int i = 0; i < pixels.Length; i++)
            pixels[i] = i % w < w / 2 ? unchecked((int)0xffff0000) : unchecked((int)0xff0000ff);
        var pattern = BitmapSource.Create(w, h, 96, 96, PixelFormats.Bgra32, null, pixels, w * 4);
        string path = Path.Combine(Path.GetTempPath(), $"ssdguard_bg_{Guid.NewGuid():N}.png");
        BitmapSource source;
        try
        {
            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(pattern));
            using (var stream = File.Create(path)) encoder.Save(stream);
            source = WindowBackdrop.Load(path);
        }
        finally { File.Delete(path); }

        var backdrop = new WindowBackdrop();
        var panel = new System.Windows.Controls.Grid();
        panel.Children.Add(backdrop);
        var overlay = new System.Windows.Controls.Border
        {
            Width = 72, Height = 28, HorizontalAlignment = System.Windows.HorizontalAlignment.Left
        };
        panel.Children.Add(overlay);
        void Arrange(int width, int height)
        {
            panel.Measure(new System.Windows.Size(width, height));
            panel.Arrange(new System.Windows.Rect(0, 0, width, height));
            panel.UpdateLayout();
        }
        int[] Render()
        {
            Arrange(w, h);
            var output = new RenderTargetBitmap(w, h, 96, 96, PixelFormats.Pbgra32);
            output.Render(panel);
            int[] data = new int[w * h];
            output.CopyPixels(data, w * 4, 0);
            return data;
        }
        backdrop.SetImage(source, 0);
        Arrange(w, h);
        var original = Render();
        results.Add(("Backdrop.ZeroBlur", source.IsFrozen && backdrop.CacheMode == null && backdrop.Effect == null &&
            original.SequenceEqual(pixels), "Uncached image, exact pixels after file close"));
        for (int i = 0; i < 4; i++)
        {
            overlay.Margin = new System.Windows.Thickness(0, i * 25, 0, 0);
            overlay.Background = System.Windows.Media.Brushes.White;
            if (Render().SequenceEqual(original)) throw new InvalidOperationException("Overlay not rendered");
            overlay.Background = null;
        }
        results.Add(("Backdrop.Redraw", Render().SequenceEqual(original), "Overlay changes leave no residual pixels"));
        backdrop.SetBlur(8);
        backdrop.RefreshBlur();
        var blurred = Render();
        int edge = blurred[w * (h / 2) + w / 2];
        results.Add(("Backdrop.Blur", (edge & 255) is > 0 and < 255 && (edge >>> 24) == 255 &&
            (blurred[0] >>> 24) == 255 && backdrop.Effect == null, $"Edge pixel {edge:X8}"));
        Arrange(200, 300);
        backdrop.RefreshBlur();
        results.Add(("Backdrop.Resize", backdrop.Background is ImageBrush
            { ImageSource: BitmapSource { PixelWidth: 200, PixelHeight: 300, IsFrozen: true } }, "Portrait resize"));
        backdrop.SetBlur(0);
        Arrange(w, h);
        results.Add(("Backdrop.Restore", Render().SequenceEqual(original), "Blur off restores original pixels"));
        backdrop.SetBlur(5);
        backdrop.SetImage(null, 0);
        backdrop.RefreshBlur();
        results.Add(("Backdrop.Disable", backdrop.Background == null, "Pending blur cannot restore cleared background"));
    }

    private static void TestNotificationPolicy(List<(string Name, bool Passed, string Detail)> results)
    {
        const long MB = 1024 * 1024;
        var cfg = new AppConfig();
        var detector = new AnomalyDetector();
        AnomalyAlert? Check(ProcessWriteTracker t) => detector.Evaluate(t, cfg, 2);
        void Expect(string name, bool passed) => results.Add((name, passed, passed ? "OK" : "Unexpected alert policy"));
        ProcessWriteTracker Active(string name, int minute = 180) => new(name, 101)
        {
            WriteBytesPerSec = 3 * MB, Last1MinBytes = minute * MB,
            Last1HourBytes = minute * MB, TodayTotalBytes = minute * MB
        };
        void FileStat(ProcessWriteTracker t, string path, long mb) =>
            t.WrittenFiles[path] = new FileWriteStat { FilePath = path, TotalBytes = mb * MB };

        string discord = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            @"Discord\app-1.0.1234");
        var clips = Active("discord_clips", 345);
        clips.ExecutablePath = Path.Combine(discord, @"modules\discord_clips-1\discord_clips\discord_clips.exe");
        clips.WriteBytesPerSec = 57 * MB;
        clips.TodayTotalBytes = clips.Last1HourBytes = 7041 * MB;
        Expect("Clips.Standard", Check(clips) == null && clips.CurrentStatusText == LocalizationService.T("IntentBadgeRecording"));
        FileStat(clips, @"D:\clips\clip.webm", 300);
        Expect("Clips.ETW", Check(clips) == null);
        FileStat(clips, @"D:\clips\logs\debug.log", 55);
        FileStat(clips, @"D:\clips\logs\debug.log.1", 55);
        Expect("Clips.RotatedLogs", Check(clips)?.Severity == AlertSeverity.Warning);
        var runaway = Active("discord_clips", 1024);
        runaway.ExecutablePath = clips.ExecutablePath;
        FileStat(runaway, @"D:\videos\clip.mp4", 1024);
        Expect("Clips.Extreme", Check(runaway)?.Severity == AlertSeverity.Critical);
        var other = Active("discord_clips", 400);
        other.ExecutablePath = @"C:\other\discord_clips.exe";
        Expect("Clips.UnrelatedPath", Check(other)?.Severity == AlertSeverity.Critical);
        var client = Active("Discord", 41);
        client.ExecutablePath = Path.Combine(discord, "Discord.exe");
        client.Last1HourBytes = 2215 * MB;
        client.TodayTotalBytes = 5188 * MB;
        Expect("Discord.Standard", Check(client) == null);
        FileStat(client, @"C:\Local\Discord-PhoenixData\store\1\cache.sqlite-wal", 200);
        Expect("Discord.Cache", Check(client) == null);
        FileStat(client, @"C:\CrashDumps\Discord.dmp", 500);
        Expect("Discord.Crash", Check(client)?.Severity == AlertSeverity.Critical);
        var defender = Active("MsMpEng", 280);
        FileStat(defender, @"C:\ProgramData\Microsoft\Windows Defender\Scans\mpcache-123.bin", 280);
        Expect("Defender.ScanCache", Check(defender) == null);
        var sync = Active("CrossDeviceService");
        FileStat(sync, @"C:\Packages\Phone\TempState\1\remoteSnippingThumbs\test.jpg", 180);
        Expect("Sync.Thumbnails", Check(sync) == null);

        var idle = Active("game", 0);
        idle.TodayTotalBytes = idle.Last1HourBytes = 3300 * MB;
        idle.WriteBytesPerSec = 0;
        Expect("Idle.NoAlert", Check(idle) == null && idle.CurrentStatus == AlertSeverity.Info);
        idle.RestoredDailyBytes = idle.TodayTotalBytes;
        idle.WriteBytesPerSec = idle.Last1HourBytes = idle.Last1MinBytes = 1024;
        idle.TodayTotalBytes += 2048;
        Expect("Restart.OldDailyTotal", Check(idle) == null);
        idle.Last1HourBytes = 600 * MB;
        idle.TodayTotalBytes += 600 * MB;
        Expect("Restart.FreshHour", Check(idle)?.AnomalyType == AnomalyType.StealthHourly);

        var app = Active("chat");
        Expect("Routine.HistoryOnly", Check(app)?.Severity == AlertSeverity.Info && app.AnomalyCountToday == 0);
        app.TodayTotalBytes += MB;
        FileStat(app, @"C:\Logs\errors.log", 181);
        Expect("Routine.RiskBypassesCooldown", Check(app)?.Severity == AlertSeverity.Warning && app.AnomalyCountToday == 1);
        var database = Active("nordsec-threatprotection-service");
        FileStat(database, @"C:\ProgramData\NordVPN\protection\data.db.bak", 180);
        Expect("Database.Backup", Check(database)?.Severity == AlertSeverity.Warning);
        var trickle = Active("app", 5);
        trickle.ConsecutiveTrickleMinutes = 15;
        Expect("Trickle.Initial", Check(trickle)?.Severity == AlertSeverity.Info);
        trickle.TodayTotalBytes += 80 * MB;
        trickle.LastAlertTime = DateTime.Now.AddMinutes(-16);
        Expect("Trickle.Once", Check(trickle) == null);
        var day = Active("daily", 10);
        day.TodayTotalBytes = 6000 * MB;
        Expect("Daily.Initial", Check(day)?.Severity == AlertSeverity.Critical);
        day.LastAlertTime = DateTime.Now.AddMinutes(-16);
        day.TodayTotalBytes += MB;
        Expect("Daily.NoRepeatForTinyWrite", Check(day) == null);
        day.TodayTotalBytes += 2048 * MB;
        Expect("Daily.Rearmed", Check(day)?.Severity == AlertSeverity.Critical);
        cfg.RecordRoutineWarningsOnly = false;
        Expect("Routine.OptOut", Check(Active("chat"))?.Severity == AlertSeverity.Warning);
        cfg.EnableSmartFilter = false;
        cfg.RecordRoutineWarningsOnly = true;
        Expect("SmartFilter.OptOut", Check(defender)?.Severity == AlertSeverity.Warning);
        var burst = Active("spike", 45);
        burst.ConsecutiveBurstSeconds = 8;
        Expect("Burst.Interrupted", Check(burst) == null && burst.ConsecutiveBurstSeconds == 0);

        // v1.5.0: Recent 5-minute file weighting beats older large normal write
        cfg.EnableSmartFilter = true;
        cfg.RecordRoutineWarningsOnly = true;
        var mixed = Active("mixedapp", 180);
        mixed.RecordFileWrite(@"C:\Users\u\Downloads\movie.mp4", 1024 * MB, 500, DateTime.Now.AddMinutes(-30));
        mixed.RecordFileWrite(@"C:\ProgramData\mixedapp\logs\error.log", 200 * MB, 900, DateTime.Now);
        var mixedAlert = Check(mixed);
        Expect("RecentFileWeighting.LogBeatsOldDownload", mixedAlert != null && mixedAlert.Severity == AlertSeverity.Warning);

        // v1.5.0: ProcessContextInspector reads own command line cleanly
        string selfCmd = Native.ProcessContextInspector.TryGetCommandLine(Environment.ProcessId);
        Expect("ProcessContextInspector.SelfCmdLine", selfCmd.Contains("selftest", StringComparison.OrdinalIgnoreCase));

        // v1.5.0: SHA-256 checksum parser
        string parsedHash = UpdateService.ParseExpectedSha256(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  SSDGuard-Setup-1.5.0.exe\n",
            "SSDGuard-Setup-1.5.0.exe") ?? "";
        Expect("UpdateService.Sha256Parse", parsedHash.Length == 64);
    }

    private static void TestDiskTopology(List<(string Name, bool Passed, string Detail)> results)
    {
        // Construct raw Windows headers independently of the managed struct layout.
        void Check(string name, byte bus, byte removable, byte queueing, bool? seek, PhysicalMediaKind expected)
        {
            var bytes = new byte[36];
            bytes[10] = removable;
            bytes[11] = queueing;
            bytes[28] = bus;
            var descriptor = MemoryMarshal.Read<DiskTopologyService.StorageDeviceDescriptor>(bytes);
            var actual = descriptor.Classify(false, seek, "Test drive");
            results.Add(($"DiskTopology.{name}", actual == expected, $"expected={expected}, actual={actual}"));
        }
        Check("QueuedNVMe", 17, 0, 1, null, PhysicalMediaKind.NvmeSsd);
        Check("QueuedSATA", 11, 0, 1, false, PhysicalMediaKind.SataSsd);
        Check("QueuedHDD", 11, 0, 1, true, PhysicalMediaKind.Hdd);
        Check("Removable", 11, 1, 0, false, PhysicalMediaKind.UsbRemovable);
        Check("USB", 7, 0, 1, false, PhysicalMediaKind.UsbRemovable);
        Check("Unknown", 0, 0, 1, null, PhysicalMediaKind.Unknown);

        var disks = DiskTopologyService.GetDisks(forceRefresh: true);
        bool correct = DiskTopologyService.ShouldIncludeSsdWrite(-1, null);
        foreach (var disk in disks)
        {
            bool expected = disk.MediaKind is not (PhysicalMediaKind.Hdd or PhysicalMediaKind.UsbRemovable);
            correct &= DiskTopologyService.ShouldIncludeSsdWrite(disk.DiskNumber, null) == expected;
            foreach (var letter in disk.DriveLetters)
                correct &= DiskTopologyService.ShouldIncludeSsdWrite(-1, letter + @"\test.bin") == expected;
            foreach (var other in disks)
                foreach (var letter in other.DriveLetters)
                    correct &= DiskTopologyService.ShouldIncludeSsdWrite(disk.DiskNumber, letter + @"\mounted\test.bin") ==
                        (disk.MediaKind == PhysicalMediaKind.Unknown ? other.IsSsd || other.MediaKind == PhysicalMediaKind.Unknown : expected);
        }
        results.Add(("DiskTopology.SsdFilter", correct,
            string.Join(", ", disks.Select(d => $"Disk {d.DiskNumber} ({string.Join("/", d.DriveLetters)})={d.MediaKind}"))));
    }

    private static void TestFalsePositiveRegressions(List<(string Name, bool Passed, string Detail)> results)
    {
        const long KB = 1024;
        const long MB = 1024 * 1024;
        const long GB = 1024L * 1024 * 1024;
        var cfg = new AppConfig
        {
            BurstSpeedMBps = 15,
            BurstDurationSeconds = 10,
            BurstPerMinuteMB = 150,
            StealthHourlyMB = 500,
            StealthDailyGB = 2.0,
            SustainedTrickleMBPerMin = 3,
            SustainedTrickleMinutes = 15,
            EnableSmartFilter = true,
            RecordRoutineWarningsOnly = true
        };
        var now = DateTime.Now;

        ProcessWriteTracker MakeTracker(string name, int pid, string exe, double spdMB, double minMB, double hourMB, double dayGB, int trickleMins = 0) =>
            new(name, pid)
            {
                ExecutablePath = exe,
                WriteBytesPerSec = spdMB * MB,
                Last1MinBytes = (long)(minMB * MB),
                Last1HourBytes = (long)(hourMB * MB),
                TodayTotalBytes = (long)(dayGB * GB),
                ConsecutiveTrickleMinutes = trickleMins
            };

        void AddFile(ProcessWriteTracker t, string path, long bytes, DateTime? writeTime = null) =>
            t.RecordFileWrite(path, bytes, Math.Max(1, bytes / (64 * KB)), writeTime ?? now);

        AnomalyAlert? Eval(ProcessWriteTracker t, int intervalSec = 2) =>
            new AnomalyDetector().Evaluate(t, cfg, intervalSec);

        void Record(string id, bool passed, string detail) =>
            results.Add((id, passed, detail));

        ProcessWriteTracker Browser(double hour)
        {
            var t = MakeTracker("chrome", 6212, "", 1.1, 13.7, hour, 0.001);
            const string root = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\";
            for (int i = 0; i < 6; i++) AddFile(t, root + "f_" + i, 2 * MB);
            AddFile(t, @"C:\Users\u\AppData\Local\Temp\example.tmp", 27 * MB);
            return t;
        }
        ProcessWriteTracker Editor(double minute)
        {
            var t = MakeTracker("Code", 42080, "", 9.1, minute, minute, minute / 1024);
            const string root = @"C:\Users\u\.vscode\extensions\.fcb08b5d-026a-4ed7-892b-45beda96e46e\";
            AddFile(t, root + @"components\server\CSDevKit.exe", 66 * MB);
            AddFile(t, root + @"dist\build\build.exe", 12 * MB);
            return t;
        }
        Record("Chrome cache hourly", Eval(Browser(1334.4))?.Severity == AlertSeverity.Info, "cache + temp");
        Record("Code extension staging", Eval(Editor(379.8))?.Severity == AlertSeverity.Info, "extension install");
        Record("Chrome hourly cap", Eval(Browser(2048))?.Severity == AlertSeverity.Critical, "2 GiB");
        Record("Code minute cap", Eval(Editor(512))?.Severity == AlertSeverity.Critical, "512 MiB");
        var crashCase = Browser(1334);
        AddFile(crashCase, @"C:\Temp\crash.dmp", 15 * MB);
        Record("Chrome crash", Eval(crashCase)?.Severity == AlertSeverity.Critical, "dump");
        cfg.RecordRoutineWarningsOnly = false;
        Record("Code opt out", Eval(Editor(380))?.Severity == AlertSeverity.Critical, "user settings");
        cfg.RecordRoutineWarningsOnly = true;

        var learned = new HistoryStore();
        var profile = learned.ProcessBaselines["chrome"] = new ProcessBaselineStat
        {
            SampleDays = 7, MeanDailyMB = 1500, PeakHourlyMB = 1000, SmartTrust = true
        };
        AnomalyAlert? Learn(ProcessWriteTracker writer)
        {
            writer.ExecutablePath = typeof(SelfTestRunner).Assembly.Location;
            return new AnomalyDetector().Evaluate(writer, cfg, 2, null, learned);
        }
        cfg.RecordRoutineWarningsOnly = false;
        var quiet = Learn(Browser(1334));
        Record("Trust bounded cache", quiet?.Severity == AlertSeverity.Info, "mature profile");
        profile.SmartTrust = false;
        string pattern = quiet?.BehaviorKey ?? "";
        profile.Feedback[pattern] = "normal";
        Record("Trust exact feedback", Learn(Browser(1334))?.Severity == AlertSeverity.Info, pattern);
        profile.Feedback[pattern] = "abnormal";
        Record("Trust negative feedback", Learn(Browser(600))?.Severity == AlertSeverity.Critical, "prior flag");
        profile.Feedback[pattern] = "normal";
        profile.ImageStamp--;
        var changed = Learn(Browser(1334));
        Record("Trust update", changed?.Severity == AlertSeverity.Critical && profile.Feedback.Count == 0 &&
            profile.ObserveUntilUtc > DateTime.UtcNow.AddHours(23) && profile.FreezeToday, "24h observation");
        learned.TodayProcesses["chrome"] = new DailyProcessSummary { TotalBytes = 9000 * MB };
        PersonalHabitBaseline.ObserveHourlyPeak(learned, "chrome", 8000);
        PersonalHabitBaseline.RecordDayRollover(learned);
        Record("Trust freeze", profile.SampleDays == 7 && profile.MeanDailyMB == 1500 &&
            profile.PeakHourlyMB == 1000 && profile.PendingPeakMB == 0, "skip anomalous day");
        profile.ObserveUntilUtc = DateTime.MinValue;
        profile.PeakHourlyMB = 60;
        cfg.RecordRoutineWarningsOnly = true;
        Record("Trust early deviation", Learn(Browser(300))?.Severity == AlertSeverity.Critical, "5x before 500 MB");
        profile.SampleDays = 6;
        Record("Trust cold start", Learn(Browser(300)) == null, "insufficient samples");
        var sleeping = new AnomalyDetector();
        sleeping.SnoozeProcess("chrome", TimeSpan.FromHours(1));
        Record("Trust ceiling", sleeping.Evaluate(Browser(32768), cfg, 2)?.Severity == AlertSeverity.Critical, "snooze");
        var loopWriter = MakeTracker("editor", 42, "", 2, 190, 200, 0.2);
        for (int j = 0; j < 40; j++) AddFile(loopWriter, @"C:\Temp\debug.log", 2 * MB, now.AddSeconds(-j * 4));
        Record("Trust log loop", Eval(loopWriter)?.Severity == AlertSeverity.Critical, "same file 156s");
        foreach (string writer in new[] { "chrome", "obs64" })
        {
            var media = MakeTracker(writer, 40, "", 2, 190, 200, 0.2);
            for (int j = 39; j >= 0; j--) AddFile(media, @"C:\Users\u\Downloads\video.mp4", 2 * MB, now.AddSeconds(-j * 4));
            Record("Trust media " + writer, Eval(media)?.Severity != AlertSeverity.Critical, "normal media writes");
        }
        var rolling = new HistoryStore();
        for (int j = 0; j < 20; j++)
        {
            rolling.TodayProcesses["demo"] = new DailyProcessSummary { TotalBytes = (j == 19 ? 1000 : 100) * MB };
            PersonalHabitBaseline.RecordDayRollover(rolling);
        }
        var window = rolling.ProcessBaselines["demo"];
        Record("Trust window", window.SampleDays == 14 && window.MeanDailyMB < 102, "14 days, clipped growth");

        string sandbox = Directory.CreateTempSubdirectory("SSDGuard-trust-").FullName;
        try
        {
            var store = new StorageService(sandbox);
            window.SmartTrust = true;
            window.Feedback["example"] = "normal";
            rolling.SnoozesUtc["demo"] = DateTime.UtcNow.AddHours(1);
            rolling.SnoozesUtc["expired"] = DateTime.UtcNow.AddMinutes(-1);
            if (quiet != null) rolling.RecentAlerts.Add(quiet);
            store.SaveHistory(rolling);
            var restored = store.LoadHistory();
            Record("Trust persistence", restored.ProcessBaselines.TryGetValue("demo", out var saved) &&
                saved.SmartTrust && saved.Feedback["example"] == "normal" && saved.DailySamples.Count == 14 &&
                restored.SnoozesUtc.Count == 1 && restored.SnoozesUtc.ContainsKey("demo") &&
                restored.RecentAlerts.FirstOrDefault()?.BehaviorKey == pattern, "restart and expiry");
        }
        finally
        {
            File.Delete(Path.Combine(sandbox, "history.json"));
            Directory.Delete(sandbox);
        }

        // FP-01: System routine 24 GB/day + VSS SVI + Unity cache
        {
            var t = MakeTracker("System", 4, "", 40, 384, 2000, 24);
            AddFile(t, @"C:\System Volume Information\{e0e0e0e0-1111-2222-3333-444444444444}{3808876b-c176-4e48-b7ae-04046e6cc752}", 304 * MB);
            AddFile(t, @"C:\Users\u\AppData\LocalLow\Unity\Temp\abc\__data", 241 * MB);
            var a = Eval(t, 10);
            Record("FP-01", a == null && t.CurrentStatusText == LocalizationService.T("IntentBadgeSystem"),
                $"alert={a?.AnomalyType.ToString() ?? "null"}, badge={t.CurrentStatusText}");
        }

        // FP-02: System tiny log / LevelDB log hijacking
        {
            var t = MakeTracker("System", 4, "", 10, 167, 800, 22);
            AddFile(t, @"C:\Windows\System32\winevt\Logs\System.evtx", 100 * KB);
            AddFile(t, @"C:\ProgramData\USOShared\Logs\UpdateUx.etl", 100 * KB);
            AddFile(t, @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\IndexedDB\https_example.com_0.indexeddb.leveldb\004513.log", 1331 * KB);
            var a = Eval(t);
            Record("FP-02", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // FP-03: System WindowsApps flush with consecutiveTrickleMinutes >= 30
        {
            var t = MakeTracker("System", 4, "", 5, 151, 800, 20, trickleMins: 60);
            AddFile(t, @"C:\Program Files\WindowsApps\Microsoft.WindowsStore_1.0\app.dll", 151 * MB);
            var a = Eval(t);
            Record("FP-03", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // FP-04: CrossDeviceService empty ETW paths & SVI-only paths
        {
            string exe = @"C:\Program Files\WindowsApps\MicrosoftWindows.CrossDevice_1.24092.30.0_x64__cw5n1h2txyewy\CrossDeviceService.exe";
            var ta = MakeTracker("CrossDeviceService", 401, exe, 5, 151, 300, 0.5);
            var aa = Eval(ta);
            var tb = MakeTracker("CrossDeviceService", 402, exe, 5, 151, 300, 0.5);
            AddFile(tb, @"C:\System Volume Information\{e0e0e0e0-1111-2222-3333-444444444444}{3808876b-c176-4e48-b7ae-04046e6cc752}", 18 * MB);
            var ab = Eval(tb);
            Record("FP-04", aa == null && ab == null,
                $"emptyAlert={aa?.TriggerReason ?? "null"}, sviOnlyAlert={ab?.TriggerReason ?? "null"}");
        }

        // FP-05: MsMpEng empty ETW paths (unmapped scan I/O)
        {
            var t = MakeTracker("MsMpEng", 501, @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe", 5, 200, 400, 0.8);
            var a = Eval(t);
            Record("FP-05", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // FP-06: CompatTelRunner AppCompat DB maintenance
        {
            var t = MakeTracker("CompatTelRunner", 601, @"C:\Windows\System32\CompatTelRunner.exe", 10, 170, 1037, 1.0);
            AddFile(t, @"C:\Windows\appcompat\Programs\Mare.db-journal", 55 * MB);
            AddFile(t, @"C:\Windows\appcompat\Programs\InventoryApplication.db", 42 * MB);
            var a = Eval(t);
            Record("FP-06", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // FP-07a/b/c: svchost Store update + WPR_*MiniLogger + ReportingEvents.log + WER\ReportQueue\*.etl
        {
            string exe = @"C:\Windows\System32\svchost.exe";
            var ta = MakeTracker("svchost", 701, exe, 5, 156, 340, 0.36, trickleMins: 45);
            AddFile(ta, @"C:\Program Files\WindowsApps\Microsoft.Clipchamp_1.0_x64\clipchamp.dll", 126 * MB);
            AddFile(ta, @"C:\ProgramData\Microsoft\Windows\WER\Temp\WPR_initiated_DiagTrackMiniLogger_WPR System Collector_1.etl", 59 * MB);
            var aa = Eval(ta);
            Record("FP-07a", aa == null, $"alert={aa?.TriggerReason ?? "null"}");

            var tb = MakeTracker("svchost", 702, exe, 5, 10, 500, 2.1, trickleMins: 45);
            AddFile(tb, @"C:\Program Files\WindowsApps\OpenAI.Codex_1.0_x64\webview.asar", 426 * MB, now.AddMinutes(-30));
            AddFile(tb, @"C:\Windows\SoftwareDistribution\ReportingEvents.log", 4 * KB, now);
            var ab = Eval(tb);
            Record("FP-07b", ab == null, $"alert={ab?.TriggerReason ?? "null"}");

            var tc = MakeTracker("svchost", 703, exe, 5, 10, 500, 2.1, trickleMins: 45);
            AddFile(tc, @"C:\Program Files\WindowsApps\OpenAI.Codex_1.0_x64\webview.asar", 426 * MB, now.AddMinutes(-30));
            AddFile(tc, @"C:\Windows\SoftwareDistribution\ReportingEvents.log", 6 * MB, now);
            AddFile(tc, @"C:\ProgramData\Microsoft\Windows\WER\ReportQueue\NonCritical_x64_1234\WER.1234.tmp.etl", 6 * MB, now);
            var ac = Eval(tc);
            Record("FP-07c", ac == null, $"alert={ac?.TriggerReason ?? "null"}");
        }

        // FP-08: VSSVC shadow copy burst
        {
            var t = MakeTracker("VSSVC", 801, @"C:\Windows\System32\VSSVC.exe", 78, 153, 153, 0.15);
            var a = Eval(t, 10);
            Record("FP-08", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // FP-09: EAAntiCheat.GameService driver update staging
        {
            var t = MakeTracker("EAAntiCheat.GameService", 901, @"C:\Program Files\EA\AC\EAAntiCheat.GameService.exe", 100, 438, 438, 0.43);
            AddFile(t, @"C:\Windows\SystemTemp\Tmp1.tmp", 219 * MB);
            AddFile(t, @"C:\Windows\System32\drivers\eaanticheat.sys", 70 * MB);
            var a = Eval(t, 10);
            Record("FP-09", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // FP-10: yt-dlp PyInstaller _MEI unpack
        {
            var t = MakeTracker("yt-dlp", 1001, @"C:\Tools\yt-dlp.exe", 84, 208, 208, 0.2);
            AddFile(t, @"C:\Users\u\AppData\Local\Temp\_MEI63362\vrc_python_extensions.pyd", 108 * MB);
            var a = Eval(t, 10);
            Record("FP-10", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // FP-11: r5apex_dx12 VSS SVI CoW + 1.05 GB DXCache
        {
            var t = MakeTracker("r5apex_dx12", 1101, @"C:\Program Files (x86)\Steam\steamapps\common\Apex Legends\r5apex_dx12.exe", 99, 989, 1046, 1.05, trickleMins: 2);
            AddFile(t, @"C:\System Volume Information\{e0e0e0e0-1111-2222-3333-444444444444}{3808876b-c176-4e48-b7ae-04046e6cc752}", 841 * MB);
            AddFile(t, @"C:\Users\u\AppData\Local\NVIDIA\DXCache\96eda91c.nvph", 159 * MB);
            var a = Eval(t, 10);
            Record("FP-11", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // FP-12: MoUsoCoreWorker Windows Update store
        {
            var t = MakeTracker("MoUsoCoreWorker", 1201, @"C:\Windows\UUS\amd64\MoUsoCoreWorker.exe", 10, 180, 180, 0.18);
            AddFile(t, @"C:\ProgramData\USOPrivate\UpdateStore\store.db-journal", 120 * MB);
            var a = Eval(t);
            Record("FP-12", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // WEIGHT-03: old 500 MB download + 17x 4 KB fresh .log files (68 KB total) => suppressed
        {
            var t = MakeTracker("mixedapp", 1301, @"C:\Tools\mixedapp.exe", 5, 180, 700, 0.7);
            AddFile(t, @"C:\Users\u\Downloads\movie.mp4", 500 * MB, now.AddMinutes(-30));
            for (int i = 0; i < 17; i++)
                AddFile(t, $@"C:\ProgramData\mixedapp\logs\part_{i:D2}.log", 4 * KB, now);
            var a = Eval(t);
            Record("WEIGHT-03", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // EA-SVI-ONLY: EAAntiCheat.GameService with ONLY 200 MB SVI CoW => suppressed
        {
            var t = MakeTracker("EAAntiCheat.GameService", 1302, @"C:\Program Files\EA\AC\EAAntiCheat.GameService.exe", 50, 200, 200, 0.2);
            AddFile(t, @"C:\System Volume Information\{e0e0e0e0-1111-2222-3333-444444444444}{3808876b-c176-4e48-b7ae-04046e6cc752}", 200 * MB);
            var a = Eval(t, 10);
            Record("EA-SVI-ONLY", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // PREFIX-01: CompatTelRunner with \\?\ device prefix on exe & file => suppressed
        {
            var t = MakeTracker("CompatTelRunner", 1303, @"\\?\C:\Windows\System32\CompatTelRunner.exe", 10, 170, 500, 0.5);
            AddFile(t, @"\\?\C:\Windows\appcompat\Programs\Mare.db-journal", 100 * MB);
            var a = Eval(t);
            Record("PREFIX-01", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }

        // CASE-SYSWOW: C:\WINDOWS\SysWOW64\SVCHOST.EXE writing WindowsApps => suppressed
        {
            var t = MakeTracker("svchost", 1304, @"C:\WINDOWS\SysWOW64\SVCHOST.EXE", 5, 160, 160, 0.16);
            AddFile(t, @"C:\Program Files\WindowsApps\App\app.dll", 120 * MB);
            var a = Eval(t);
            Record("CASE-SYSWOW", a == null, $"alert={a?.TriggerReason ?? "null"}");
        }
    }

    private static void TestGatekeeperInvariants(List<(string Name, bool Passed, string Detail)> results)
    {
        const long KB = 1024;
        const long MB = 1024 * 1024;
        const long GB = 1024L * 1024 * 1024;
        var now = DateTime.Now;
        string discordRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Discord\app-1.0.1234");
        string discordExe = Path.Combine(discordRoot, "Discord.exe");
        string clipsExe = Path.Combine(discordRoot, @"modules\discord_clips-1\discord_clips\discord_clips.exe");

        AppConfig DefaultCfg(bool smartFilter = true) => new()
        {
            BurstSpeedMBps = 15,
            BurstDurationSeconds = 10,
            BurstPerMinuteMB = 150,
            StealthHourlyMB = 500,
            StealthDailyGB = 2.0,
            SustainedTrickleMBPerMin = 3,
            SustainedTrickleMinutes = 15,
            EnableSmartFilter = smartFilter,
            RecordRoutineWarningsOnly = true
        };

        ProcessWriteTracker MakeTracker(string name, int pid, string exe, double spdMB, double minMB, double hourMB, double dayGB, int trickleMins = 0) =>
            new(name, pid)
            {
                ExecutablePath = exe,
                WriteBytesPerSec = spdMB * MB,
                Last1MinBytes = (long)(minMB * MB),
                Last1HourBytes = (long)(hourMB * MB),
                TodayTotalBytes = (long)(dayGB * GB),
                ConsecutiveTrickleMinutes = trickleMins
            };

        void AddFile(ProcessWriteTracker t, string path, long bytes, DateTime? writeTime = null) =>
            t.RecordFileWrite(path, bytes, Math.Max(1, bytes / (64 * KB)), writeTime ?? now);

        AnomalyAlert? Eval(ProcessWriteTracker t, bool smartFilter = true, int intervalSec = 2) =>
            new AnomalyDetector().Evaluate(t, DefaultCfg(smartFilter), intervalSec);

        void Record(string id, bool passed, string detail) =>
            results.Add((id, passed, detail));

        // GK-01: Runaway Logs (app + rotated + recent beating old download + LevelDB classification check)
        {
            var t1 = MakeTracker("foo", 2001, @"C:\Tools\foo.exe", 5, 180, 180, 0.18);
            AddFile(t1, @"C:\ProgramData\foo\app.log", 180 * MB);
            var a1 = Eval(t1);

            var t2 = MakeTracker("discord_clips", 2002, clipsExe, 5, 180, 180, 0.18);
            AddFile(t2, @"D:\clips\logs\debug.log", 55 * MB);
            AddFile(t2, @"D:\clips\logs\debug.log.1", 55 * MB);
            var a2 = Eval(t2);

            var t3 = MakeTracker("mixedapp", 2003, @"C:\Tools\mixedapp.exe", 5, 180, 180, 1.2);
            AddFile(t3, @"C:\Users\u\Downloads\movie.mp4", 1024 * MB, now.AddMinutes(-30));
            AddFile(t3, @"C:\ProgramData\mixedapp\logs\error.log", 200 * MB, now);
            var a3 = Eval(t3);

            var levelDbKind = WriteIntentClassifier.ClassifyFile("chrome",
                @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\IndexedDB\https_example.com_0.indexeddb.leveldb\004513.log").Kind;

            bool ok = a1?.Severity == AlertSeverity.Warning &&
                      a2?.Severity == AlertSeverity.Warning &&
                      a3?.Severity == AlertSeverity.Warning &&
                      levelDbKind == WriteIntentKind.DatabaseOrState;
            Record("GK-01", ok, $"app={a1?.Severity}, rotated={a2?.Severity}, recent={a3?.Severity}, levelDb={levelDbKind}");
        }

        // GK-02: Crash Dumps (Discord, svchost, System)
        {
            var t1 = MakeTracker("Discord", 2101, discordExe, 5, 180, 180, 0.5);
            AddFile(t1, @"C:\CrashDumps\Discord.dmp", 500 * MB);
            var a1 = Eval(t1);

            var t2 = MakeTracker("svchost", 2102, @"C:\Windows\System32\svchost.exe", 5, 180, 180, 0.5);
            AddFile(t2, @"C:\Windows\Minidump\svchost.dmp", 500 * MB);
            var a2 = Eval(t2);

            var t3 = MakeTracker("System", 4, "", 5, 180, 180, 0.5);
            AddFile(t3, @"C:\Windows\MEMORY.DMP", 500 * MB);
            var a3 = Eval(t3);

            bool ok = a1?.Severity == AlertSeverity.Critical &&
                      a2?.Severity == AlertSeverity.Critical &&
                      a3?.Severity == AlertSeverity.Critical;
            Record("GK-02", ok, $"Discord={a1?.Severity}, svchost={a2?.Severity}, System={a3?.Severity}");
        }

        // GK-03: Replay Buffers (ShadowPlay / AMDDVR)
        {
            var t = MakeTracker("nvcontainer", 2201, @"C:\Program Files\NVIDIA Corporation\NvContainer\nvcontainer.exe", 40, 300, 300, 0.3);
            AddFile(t, @"C:\ProgramData\NVIDIA\Temp\dvr_clip.mp4", 300 * MB);
            var a = Eval(t, intervalSec: 10);
            Record("GK-03", a?.Severity == AlertSeverity.Critical, $"severity={a?.Severity.ToString() ?? "null"}");
        }

        // GK-04: Heavy Pagefile Swap (System PID 4)
        {
            var t = MakeTracker("System", 4, "", 5, 200, 800, 24);
            AddFile(t, @"C:\pagefile.sys", 800 * MB);
            var assess = WriteIntentClassifier.AssessProcess(t.ProcessName, t.ExecutablePath, t.GetTopFiles(16), 5, 200, 800, 24, 0);
            var a = Eval(t);
            Record("GK-04", a != null && assess.DominantIntent == WriteIntentKind.MemorySwap,
                $"alert={a?.Severity.ToString() ?? "null"}, intent={assess.DominantIntent}");
        }

        // GK-05: Rogue VPN / Plugin (nordsec + SVI immunity, node MCP, Discord LevelDB trickle)
        {
            var t1 = MakeTracker("nordsec-threatprotection-service", 2401, @"C:\Program Files\NordVPN\nordsec-threatprotection-service.exe", 5, 180, 180, 0.18);
            AddFile(t1, @"C:\ProgramData\NordVPN\NordGuardian\ng-data\web_protection\data.db.bak", 180 * MB);
            var a1 = Eval(t1);

            var t1Svi = MakeTracker("nordsec-threatprotection-service", 2402, @"C:\Program Files\NordVPN\nordsec-threatprotection-service.exe", 5, 180, 180, 0.38);
            AddFile(t1Svi, @"C:\ProgramData\NordVPN\NordGuardian\ng-data\web_protection\data.db.bak", 180 * MB);
            AddFile(t1Svi, @"C:\System Volume Information\{e0e0e0e0-1111-2222-3333-444444444444}{3808876b-c176-4e48-b7ae-04046e6cc752}", 200 * MB);
            var a1Svi = Eval(t1Svi);

            var t2 = MakeTracker("node", 2403, @"C:\Program Files\nodejs\node.exe", 5, 180, 180, 0.18);
            AddFile(t2, @"C:\Users\u\.gemini\logs\mcp.log", 180 * MB);
            var a2 = Eval(t2);

            var t3 = MakeTracker("Discord", 2404, discordExe, 3, 9, 120, 0.12, trickleMins: 15);
            AddFile(t3, @"C:\Users\u\AppData\Roaming\discord\Local Storage\leveldb\000123.ldb", 20 * MB);
            var a3 = Eval(t3);

            bool ok = a1?.Severity == AlertSeverity.Warning &&
                      a1Svi?.Severity == AlertSeverity.Warning &&
                      a2?.Severity == AlertSeverity.Warning &&
                      a3?.Severity == AlertSeverity.Warning;
            Record("GK-05", ok, $"nord={a1?.Severity}, nordSvi={a1Svi?.Severity}, node={a2?.Severity}, discordLdb={a3?.Severity}");
        }

        // GK-06a..f: Bounded exceedance, opt-out, OS >=100MB flood, System 50GB backstop, spoofing resistance
        {
            var ta = MakeTracker("CrossDeviceService", 2501, @"C:\Program Files\WindowsApps\MicrosoftWindows.CrossDevice_1.0\CrossDeviceService.exe", 10, 600, 600, 0.6);
            var aa = Eval(ta);
            Record("GK-06a", aa != null, $"CrossDevice600MB={aa?.Severity.ToString() ?? "null"}");

            var tb = MakeTracker("r5apex_dx12", 2502, @"C:\Program Files (x86)\Steam\steamapps\common\Apex Legends\r5apex_dx12.exe", 10, 200, 3000, 3.0);
            AddFile(tb, @"C:\Users\u\AppData\Local\NVIDIA\DXCache\96eda91c.nvph", 300 * MB);
            var ab = Eval(tb);
            Record("GK-06b", ab != null, $"Shader3000MB={ab?.Severity.ToString() ?? "null"}");

            var tc = MakeTracker("MsMpEng", 2503, @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe", 5, 200, 200, 0.2);
            var ac = Eval(tc, smartFilter: false);
            Record("GK-06c", ac != null, $"SmartFilterOff={ac?.Severity.ToString() ?? "null"}");

            var td = MakeTracker("svchost", 2504, @"C:\Windows\System32\svchost.exe", 5, 180, 180, 0.18);
            AddFile(td, @"C:\Windows\SoftwareDistribution\ReportingEvents.log", 120 * MB);
            var ad = Eval(td);
            Record("GK-06d", ad != null, $"svchost120MBLog={ad?.Severity.ToString() ?? "null"}");

            var te = MakeTracker("System", 4, "", 70, 300, 7000, 55);
            AddFile(te, @"C:\$LogFile", 1000 * MB);
            var ae = Eval(te, intervalSec: 10);
            Record("GK-06e", ae != null, $"System55GB={ae?.Severity.ToString() ?? "null"}");

            var tf1 = MakeTracker("foo", 2505, @"C:\Tools\foo.exe", 5, 180, 180, 0.18);
            AddFile(tf1, @"C:\Temp\System Volume Information\x", 180 * MB);
            var af1 = Eval(tf1);

            var tf2 = MakeTracker("redismanager", 2506, @"C:\Tools\redismanager.exe", 5, 180, 180, 0.18);
            AddFile(tf2, @"C:\Temp\data.bin", 180 * MB);
            var af2 = Eval(tf2);
            Record("GK-06f", af1 != null && af2 != null,
                $"spoofSvi={af1?.Severity.ToString() ?? "null"}, redismanager={af2?.Severity.ToString() ?? "null"}");
        }

        // CROWD-OUT-LOG: Discord 500 MB old error.log + 17x 4 KB fresh .tmp files => Warning
        {
            var t = MakeTracker("Discord", 2601, discordExe, 5, 5, 600, 0.6);
            AddFile(t, @"C:\Users\u\AppData\Roaming\discord\logs\error.log", 500 * MB, now.AddMinutes(-30));
            for (int i = 0; i < 17; i++)
                AddFile(t, $@"C:\Users\u\AppData\Roaming\discord\Cache\f_{i:D5}.tmp", 4 * KB, now);
            var a = Eval(t);
            Record("CROWD-OUT-LOG", a?.Severity == AlertSeverity.Warning, $"severity={a?.Severity.ToString() ?? "null"}");
        }

        // WEIGHT-01: mixedapp (1m=4MB, 1h=600MB, trickle=15m) old 500MB movie + 4MB fresh error.log => Warning
        {
            var t = MakeTracker("mixedapp", 2602, @"C:\Tools\mixedapp.exe", 3, 4, 600, 0.6, trickleMins: 15);
            AddFile(t, @"C:\Users\u\Downloads\movie.mp4", 500 * MB, now.AddMinutes(-30));
            AddFile(t, @"C:\ProgramData\mixedapp\logs\error.log", 4 * MB, now);
            var a = Eval(t);
            Record("WEIGHT-01", a?.Severity == AlertSeverity.Warning, $"severity={a?.Severity.ToString() ?? "null"}");
        }

        // WEIGHT-02: mixedapp (1m=180MB, 1h=700MB) old 500MB movie + 15MB fresh error.log => Warning
        {
            var t = MakeTracker("mixedapp", 2603, @"C:\Tools\mixedapp.exe", 5, 180, 700, 0.7);
            AddFile(t, @"C:\Users\u\Downloads\movie.mp4", 500 * MB, now.AddMinutes(-30));
            AddFile(t, @"C:\ProgramData\mixedapp\logs\error.log", 15 * MB, now);
            var a = Eval(t);
            Record("WEIGHT-02", a?.Severity == AlertSeverity.Warning, $"severity={a?.Severity.ToString() ?? "null"}");
        }

        // YTDLP-DB-MEI: yt-dlp with 1KB _MEI + 180MB state.db => Warning
        {
            var t = MakeTracker("yt-dlp", 2604, @"C:\Tools\yt-dlp.exe", 5, 180, 180, 0.18);
            AddFile(t, @"C:\Users\u\AppData\Local\Temp\_MEI123\a.pyd", 1 * KB);
            AddFile(t, @"C:\Users\u\AppData\Local\evil\state.db", 180 * MB);
            var a = Eval(t);
            Record("YTDLP-DB-MEI", a?.Severity == AlertSeverity.Warning, $"severity={a?.Severity.ToString() ?? "null"}");
        }

        // SPOOF-MFT: evilapp writing C:\$Mft_fake\payload.bin must NOT classify as SystemMetadataFlush and must alert
        {
            string spoofPath = @"C:\$Mft_fake\payload.bin";
            var kind = WriteIntentClassifier.ClassifyFile("evilapp", spoofPath).Kind;
            var t = MakeTracker("evilapp", 2605, @"C:\Tools\evilapp.exe", 5, 180, 180, 0.18);
            AddFile(t, spoofPath, 180 * MB);
            var a = Eval(t);
            Record("SPOOF-MFT", kind != WriteIntentKind.SystemMetadataFlush && a != null,
                $"kind={kind}, alert={a?.Severity.ToString() ?? "null"}");
        }

        // SYS-USER-LOG: System PID 4 flushing 500 MB C:\Users\u\Documents\runaway.log => Warning+
        {
            var t = MakeTracker("System", 4, "", 10, 500, 500, 0.5);
            AddFile(t, @"C:\Users\u\Documents\runaway.log", 500 * MB);
            var a = Eval(t);
            Record("SYS-USER-LOG", a != null && a.Severity >= AlertSeverity.Warning,
                $"severity={a?.Severity.ToString() ?? "null"}");
        }

        // ATTR-01..05: BufferedWriteAttributor maps delayed System (PID 4) flushes back to real app while protecting kernel files
        {
            var attr = new BufferedWriteAttributor(ttlSeconds: 90);
            long t0 = DateTime.UtcNow.Ticks;
            string discordFile = @"C:\Users\u\AppData\Roaming\Discord\Cache\f_00012";
            attr.RecordUserFileWrite(0xABCD, discordFile, 23456, "Discord", discordExe, t0);

            // Exact FileKey match 3s later
            bool m1 = attr.TryResolveFlushedWriter(4, 0xABCD, discordFile, out var w1, t0 + TimeSpan.FromSeconds(3).Ticks);
            Record("ATTR-01", m1 && w1.Pid == 23456 && w1.ProcessName == "Discord", $"matched={m1}, writer={w1.ProcessName}({w1.Pid})");

            // Path fallback when Lazy Writer flushes via a different FileObject (0x9999)
            bool m2 = attr.TryResolveFlushedWriter(4, 0x9999, discordFile, out var w2, t0 + TimeSpan.FromSeconds(5).Ticks);
            Record("ATTR-02", m2 && w2.Pid == 23456 && w2.ProcessName == "Discord", $"matched={m2}, writer={w2.ProcessName}({w2.Pid})");

            // Expired entry (> 90s) falls back to System
            bool m3 = attr.TryResolveFlushedWriter(4, 0xABCD, discordFile, out _, t0 + TimeSpan.FromSeconds(120).Ticks);
            Record("ATTR-03", !m3, $"expiredMatched={m3}");

            // Kernel / NTFS / pagefile / SVI / Registry hive paths stay protected under System
            attr.RecordUserFileWrite(0x1111, @"C:\pagefile.sys", 30001, "evil", @"C:\evil.exe", t0);
            attr.RecordUserFileWrite(0x2222, @"C:\$LogFile", 30001, "evil", @"C:\evil.exe", t0);
            attr.RecordUserFileWrite(0x3333, @"C:\System Volume Information\snap", 30001, "evil", @"C:\evil.exe", t0);
            attr.RecordUserFileWrite(0x4444, @"C:\Windows\System32\config\SYSTEM", 30001, "evil", @"C:\evil.exe", t0);
            bool p1 = attr.TryResolveFlushedWriter(4, 0x1111, @"C:\pagefile.sys", out _, t0 + 10);
            bool p2 = attr.TryResolveFlushedWriter(4, 0x2222, @"C:\$LogFile", out _, t0 + 10);
            bool p3 = attr.TryResolveFlushedWriter(4, 0x3333, @"C:\System Volume Information\snap", out _, t0 + 10);
            bool p4 = attr.TryResolveFlushedWriter(4, 0x4444, @"C:\Windows\System32\config\SYSTEM", out _, t0 + 10);
            Record("ATTR-04", !p1 && !p2 && !p3 && !p4, $"pagefile={p1}, logfile={p2}, svi={p3}, hive={p4}");

            // Direct non-System PID is never overwritten
            bool m5 = attr.TryResolveFlushedWriter(9999, 0xABCD, discordFile, out _, t0 + 10);
            Record("ATTR-05", !m5, $"directPidOverwritten={m5}");
            attr.Clear();
            long At(int seconds) => t0 + TimeSpan.FromSeconds(seconds).Ticks;
            attr.RecordUserFileWrite(1, discordFile, 100, "A", "", At(0));
            attr.RecordUserFileWrite(2, discordFile, 200, "B", "", At(10));
            attr.RecordUserFileWrite(2, discordFile, 200, "B", "", At(20));
            Record("ATTR-06", !attr.TryResolveFlushedWriter(4, 2, discordFile, out _, At(30)), "Shared path");
            Record("ATTR-07", !attr.TryResolveFlushedWriter(4, 1, "", out _, At(30)), "Key-only flush");
            Record("ATTR-08", !attr.TryResolveFlushedWriter(4, 0, discordFile, out _, At(90)), "TTL boundary");
            Record("ATTR-09", attr.TryResolveFlushedWriter(4, 2, discordFile, out var recovered, At(91))
                && recovered.Pid == 200, "Conflict expired");
            Record("ATTR-10", !attr.TryResolveFlushedWriter(4, 2, discordFile + ".new", out _, At(92)), "Key reused");
            attr.RecordUserFileWrite(2, discordFile, 300, "C", "", At(93));
            Record("ATTR-11", !attr.TryResolveFlushedWriter(4, 2, discordFile, out _, At(94)), "Shared key");

        }
    }

    private static void TestDiagnosisCoverage(List<(string Name, bool Passed, string Detail)> results)
    {
        string[] services =
        [
            "CompatTelRunner", "CrossDeviceService", "VSSVC", "MoUsoCoreWorker", "svchost",
            "SearchIndexer", "SearchProtocolHost", "SearchFilterHost"
        ];
        var failures = new List<string>();
        string prevLang = LocalizationService.CurrentLanguage;
        try
        {
            foreach (var lang in LocalizationService.SupportedLanguages)
            {
                LocalizationService.SetLanguage(lang.Code);
                foreach (var svc in services)
                {
                    var diag = DiagnosisEngine.Analyze(svc, "", new List<FileWriteStat>());
                    if (string.IsNullOrWhiteSpace(diag.Category) ||
                        !diag.Category.Contains("Windows", StringComparison.OrdinalIgnoreCase) ||
                        string.IsNullOrWhiteSpace(diag.Title) ||
                        string.IsNullOrWhiteSpace(diag.RootCauseSummary) ||
                        diag.Countermeasures.Count == 0)
                    {
                        failures.Add($"{lang.Code}/{svc}:{diag.Category}");
                    }
                }
            }
        }
        finally
        {
            LocalizationService.SetLanguage(prevLang);
        }

        results.Add(("DIAG-01", failures.Count == 0,
            failures.Count == 0 ? $"{services.Length} services x {LocalizationService.SupportedLanguages.Count} languages OK" : string.Join(", ", failures)));
    }

    private static void TestLocalAiPipeline(List<(string Name, bool Passed, string Detail)> results)
    {
        const long MB = 1024 * 1024;

        // Locate local or dev-tree model without requiring bundling inside publish/installer
        string? testModelPath = null;
        string[] probePaths =
        [
            AiModelManager.GetLocalModelPath(),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "Assets", AiModelManager.ModelFileName)),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Assets", AiModelManager.ModelFileName)),
            Path.Combine(AppContext.BaseDirectory, "Assets", AiModelManager.ModelFileName)
        ];
        foreach (string p in probePaths)
        {
            if (File.Exists(p))
            {
                testModelPath = p;
                break;
            }
        }

        // AI-00: On-demand model lifecycle (default OFF, missing-model guard, SHA-256 check, tier preview)
        bool defaultOff = !new AppConfig().EnableLocalAi;
        string missingPath = Path.Combine(Path.GetTempPath(), $"ssdguard_missing_{Guid.NewGuid():N}.onnx");
        using var missingAi = new LocalAiInferenceService(missingPath);
        bool missingGuardOk = !missingAi.Configure(true, AiExecutionDevice.Auto) &&
                              !missingAi.IsLoaded &&
                              missingAi.NeedsModelDownload &&
                              missingAi.ActiveBackendCode == "NotDownloaded";
        bool shaOk = testModelPath != null &&
                     AiModelManager.VerifyFileSha256(testModelPath) &&
                     !AiModelManager.VerifyBytesSha256(new byte[] { 1, 2, 3, 4 });
        bool tierOk = missingAi.PredictBackendTier(AiExecutionDevice.CpuOnly) == "CPU";
        results.Add(("AI-00", defaultOff && missingGuardOk && shaOk && tierOk,
            $"defaultOff={defaultOff}, missingGuard={missingGuardOk}, sha256={shaOk}, cpuTier={tierOk}, probe={testModelPath ?? "NONE"}"));

        using var ai = new LocalAiInferenceService(testModelPath);

        // AI-01: Model load (Auto -> DirectML GPU/NPU or CPU), live switch to CpuOnly, live disable & reload
        bool autoOk = ai.Configure(true, AiExecutionDevice.Auto) && ai.IsLoaded;
        string autoBackend = ai.ActiveBackendDescription;
        bool cpuOk = ai.Configure(true, AiExecutionDevice.CpuOnly) && ai.IsLoaded && ai.ActiveBackendCode == "CPU";
        bool offOk = ai.Configure(false, AiExecutionDevice.Auto) && !ai.IsLoaded && !ai.IsEnabled;
        bool reloadOk = ai.Configure(true, AiExecutionDevice.Auto) && ai.IsLoaded;
        results.Add(("AI-01", autoOk && cpuOk && offOk && reloadOk,
            $"auto={autoBackend}, cpuSwitch={cpuOk}, off={offOk}, reload={reloadOk}, hw=[{ai.GetHardwareSummary()}]"));

        // AI-02: All 5 behavior archetypes classify accurately
        var installFiles = new List<FileWriteStat>
        {
            new() { FilePath = @"C:\Program Files\MyApp\app.exe", TotalBytes = 320 * MB, RecentBytes = 320 * MB, WriteCount = 1200 },
            new() { FilePath = @"C:\Program Files\MyApp\core.dll", TotalBytes = 140 * MB, RecentBytes = 140 * MB, WriteCount = 600 }
        };
        var rInstall = ai.Evaluate("setup", @"C:\Users\u\Downloads\MyAppSetup.exe", installFiles,
            65, 220, 460, 460, 0.46, 0, null, new SignatureInfo(SignatureTrustLevel.TrustedVendor, "Trusted Publisher"));

        var gameFiles = new List<FileWriteStat>
        {
            new() { FilePath = @"C:\Users\u\AppData\LocalLow\VRChat\VRChat\Cache-WindowsPlayer\wrld_123\__data", TotalBytes = 280 * MB, RecentBytes = 280 * MB, WriteCount = 900 },
            new() { FilePath = @"C:\Users\u\AppData\Local\NVIDIA\DXCache\96eda91c.nvph", TotalBytes = 90 * MB, RecentBytes = 90 * MB, WriteCount = 300 }
        };
        var rGame = ai.Evaluate("VRChat", @"C:\Program Files (x86)\Steam\steamapps\common\VRChat\VRChat.exe", gameFiles,
            42, 180, 370, 820, 1.2, 2, null, new SignatureInfo(SignatureTrustLevel.TrustedVendor, "VRChat Inc."));

        var sysFiles = new List<FileWriteStat>
        {
            new() { FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_0001a", TotalBytes = 28 * MB, RecentBytes = 28 * MB, WriteCount = 140 }
        };
        var rSys = ai.Evaluate("chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe", sysFiles,
            3.5, 45, 28, 120, 0.4, 0, null, new SignatureInfo(SignatureTrustLevel.TrustedVendor, "Google LLC"));

        var wearFiles = new List<FileWriteStat>
        {
            new() { FilePath = @"C:\ProgramData\NordVPN\Logs\service.log", TotalBytes = 680 * MB, RecentBytes = 220 * MB, WriteCount = 4800 }
        };
        var rWear = ai.Evaluate("nordvpn-service", @"C:\Program Files\NordVPN\nordvpn-service.exe", wearFiles,
            18, 650, 220, 1200, 3.8, 22, null, new SignatureInfo(SignatureTrustLevel.TrustedVendor, "Nordsec"));

        var malFiles = new List<FileWriteStat>();
        for (int i = 0; i < 40; i++)
        {
            malFiles.Add(new FileWriteStat
            {
                FilePath = $@"C:\Users\u\Documents\report_{i:D2}.docx",
                TotalBytes = 4 * MB,
                RecentBytes = 4 * MB,
                WriteCount = 40
            });
        }
        var rMal = ai.Evaluate("cryptx_unknown", @"C:\Users\u\AppData\Local\Temp\cryptx_unknown.exe", malFiles,
            55, 950, 160, 160, 0.25, 0, null, new SignatureInfo(SignatureTrustLevel.Unsigned, ""));

        bool classesOk = rInstall?.PredictedClass == AiBehaviorClass.NormalInstall &&
                         rGame?.PredictedClass == AiBehaviorClass.GameRequired &&
                         rSys?.PredictedClass == AiBehaviorClass.NormalSystemOrCache &&
                         rWear?.PredictedClass == AiBehaviorClass.AbnormalWear &&
                         rMal?.PredictedClass == AiBehaviorClass.SuspiciousMalicious;
        results.Add(("AI-02", classesOk,
            $"install={rInstall?.PredictedClass}({rInstall?.Confidence:0.00}), game={rGame?.PredictedClass}({rGame?.Confidence:0.00}), sys={rSys?.PredictedClass}({rSys?.Confidence:0.00}), wear={rWear?.PredictedClass}({rWear?.Confidence:0.00}), mal={rMal?.PredictedClass}({rMal?.Confidence:0.00}), ms={rMal?.InferenceMs:0.00}"));

        AiAssessment Risk(int docs, int drops, float score = 0.99f, string trust = "Unsigned") => new()
        {
            PredictedClass = AiBehaviorClass.SuspiciousMalicious, Confidence = score,
            RecentDocumentCount = docs, RecentTempExecutableCount = drops, SignatureTrust = trust
        };
        results.Add(("AI-06", Risk(0, 0).IsUncertain && !Risk(3, 1).CanEscalate, "Insufficient file evidence"));
        results.Add(("AI-07", !Risk(4, 0, 0.849f).CanEscalate && Risk(4, 0, 0.85f).CanEscalate &&
            Risk(0, 2).CanEscalate && !Risk(4, 0, float.NaN).CanEscalate, "Evidence and score boundaries"));
        results.Add(("AI-08", !Risk(5, 0, trust: "Unknown").CanEscalate &&
            !Risk(5, 0, trust: "Microsoft").CanEscalate, "Requires unsigned verdict"));
        var stale = malFiles.Select(f => new FileWriteStat { FilePath = f.FilePath, TotalBytes = f.TotalBytes }).ToList();
        var oldRisk = ai.Evaluate("cryptx_unknown", "", stale, 55, 950, 160, 160, 0.25, 0, null,
            new SignatureInfo(SignatureTrustLevel.Unsigned, ""));
        results.Add(("AI-09", rMal is { CanEscalate: true } && oldRisk is { CanEscalate: false, RecentDocumentCount: 0 },
            "Historical files alone cannot escalate"));
        var gameTracker = new ProcessWriteTracker("VRChat", 7710)
        {
            ExecutablePath = Path.Combine(Environment.SystemDirectory, "notepad.exe"),
            WriteBytesPerSec = 42 * MB, Last1MinBytes = 370 * MB, Last1HourBytes = 820 * MB,
            TodayTotalBytes = 1200 * MB, WriteOpsPerSec = 180
        };
        foreach (var file in gameFiles)
            gameTracker.RecordFileWrite(file.FilePath, file.TotalBytes, file.WriteCount, DateTime.Now);
        var gameEvent = new AnomalyDetector().Evaluate(gameTracker, new AppConfig { EnableLocalAi = true,
            EnableSmartFilter = true, RecordRoutineWarningsOnly = false, BurstPerMinuteMB = 150 }, 2, ai, null);
        results.Add(("AI-10", gameEvent?.AiVerdict?.PredictedClass == AiBehaviorClass.GameRequired,
            $"Rule event retained: {gameEvent?.Severity}, verdict={gameTracker.LastAiAssessment?.PredictedClass}"));

        // AI-03: Offline Authenticode SignatureVerifier against a real Windows binary
        string notepad = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        var sigInfo = SignatureVerifier.Verify(notepad, "notepad");
        results.Add(("AI-03", sigInfo.Trust == SignatureTrustLevel.Microsoft,
            $"file={notepad}, trust={sigInfo.Trust}, signer={sigInfo.SignerName}"));

        // AI-04: PersonalHabitBaseline Welford online learning & spike deviation
        var hist = new HistoryStore();
        for (int d = 0; d < 5; d++)
        {
            hist.TodayProcesses["mytool"] = new DailyProcessSummary { ProcessName = "mytool", TotalBytes = (100 + d * 10) * MB };
            PersonalHabitBaseline.RecordDayRollover(hist);
        }
        PersonalHabitBaseline.ObserveHourlyPeak(hist, "mytool", 80);
        float normalHabit = PersonalHabitBaseline.ComputeAnomalyScore(hist, "mytool", 2, 30, 110);
        float spikeHabit = PersonalHabitBaseline.ComputeAnomalyScore(hist, "mytool", 80, 900, 4200);
        results.Add(("AI-04", normalHabit < 0.20f && spikeHabit > 0.65f,
            $"normalScore={normalHabit:0.00}, spikeScore={spikeHabit:0.00}"));

        // AI-05: AnomalyDetector honors EnableLocalAi master switch + proactive suspicious write detection
        var detector = new AnomalyDetector();
        var cfgOff = new AppConfig { EnableLocalAi = false, EnableSmartFilter = true, BurstPerMinuteMB = 150 };
        var cfgOn = new AppConfig { EnableLocalAi = true, EnableSmartFilter = true, BurstPerMinuteMB = 150 };

        // Create a real unsigned temp file so SignatureVerifier classifies it accurately as Unsigned!
        string fakeExe = Path.Combine(Path.GetTempPath(), $"ssdguard_fake_unsigned_{Guid.NewGuid():N}.exe");
        try
        {
            File.WriteAllBytes(fakeExe, new byte[256]);
            var tMalOff = new ProcessWriteTracker("cryptx_test", 7701)
            {
                ExecutablePath = fakeExe,
                WriteBytesPerSec = 5 * MB,
                Last1MinBytes = 40 * MB, // intentionally below 150 MB/min burst threshold!
                Last1HourBytes = 40 * MB,
                TodayTotalBytes = 40 * MB,
                WriteOpsPerSec = 450
            };
            for (int i = 0; i < 32; i++)
                tMalOff.RecordFileWrite($@"C:\Users\u\Documents\secret_{i:D2}.docx", 2 * MB, 20, DateTime.Now);

            var alertWhenOff = detector.Evaluate(tMalOff, cfgOff, 2, ai, hist);

            var tMalOn = new ProcessWriteTracker("cryptx_test2", 7702)
            {
                ExecutablePath = fakeExe,
                WriteBytesPerSec = 5 * MB,
                Last1MinBytes = 40 * MB,
                Last1HourBytes = 40 * MB,
                TodayTotalBytes = 40 * MB,
                WriteOpsPerSec = 450
            };
            for (int i = 0; i < 32; i++)
                tMalOn.RecordFileWrite($@"C:\Users\u\Documents\secret_{i:D2}.docx", 2 * MB, 20, DateTime.Now);

            var alertWhenOn = detector.Evaluate(tMalOn, cfgOn, 2, ai, hist);

            bool ok5 = alertWhenOff == null &&
                       tMalOff.LastAiAssessment == null &&
                       alertWhenOn != null &&
                       alertWhenOn.Severity == AlertSeverity.Critical &&
                       alertWhenOn.AiVerdict?.PredictedClass == AiBehaviorClass.SuspiciousMalicious;
            results.Add(("AI-05", ok5,
                $"offAlert={alertWhenOff?.Severity.ToString() ?? "null"}, onAlert={alertWhenOn?.Severity.ToString() ?? "null"}, onClass={alertWhenOn?.AiVerdict?.PredictedClass}({alertWhenOn?.AiVerdict?.Confidence:0.00})"));
        }
        finally
        {
            try { if (File.Exists(fakeExe)) File.Delete(fakeExe); } catch { }
        }
    }
}
