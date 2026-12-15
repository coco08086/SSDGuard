using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using SSDGuard.Models;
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
            var sysRoutine = new ProcessWriteTracker("System", 4) { TodayTotalBytes = 3L * 1024 * 1024 * 1024 };
            sysRoutine.WrittenFiles[@"C:\$LogFile"] = new FileWriteStat { FilePath = @"C:\$LogFile", TotalBytes = 2500L * 1024 * 1024 };
            sysRoutine.WrittenFiles[@"C:\Users\u\.gemini\tmp.dat"] = new FileWriteStat { FilePath = @"C:\Users\u\.gemini\tmp.dat", TotalBytes = 10L * 1024 * 1024 };
            var aSysRoutine = detector.Evaluate(sysRoutine, cfg, 2);
            var sysDiagCheck = DiagnosisEngine.Analyze("System", "", sysRoutine.GetTopFiles(5));

            // Case C: System heavy pagefile.sys swap (800 MB) => MUST ALERT!
            var sysSwap = new ProcessWriteTracker("System", 4) { TodayTotalBytes = 3L * 1024 * 1024 * 1024 };
            sysSwap.WrittenFiles[@"C:\pagefile.sys"] = new FileWriteStat { FilePath = @"C:\pagefile.sys", TotalBytes = 800L * 1024 * 1024 };
            var aSysSwap = detector.Evaluate(sysSwap, cfg, 2);

            // Case D: nordsec-threatprotection-service writing 180 MB logs => MUST ALERT!
            var nord = new ProcessWriteTracker("nordsec-threatprotection-service", 9002) { Last1MinBytes = 180L * 1024 * 1024 };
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
}
