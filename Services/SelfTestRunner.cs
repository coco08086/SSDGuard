using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using SSDGuard.Models;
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
}
