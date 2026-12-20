using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace SSDGuard.Models;

public enum MonitoringMode
{
    StandardIo,
    AdminEtw
}

public enum AlertSeverity
{
    Info,
    Warning,
    Critical
}

public enum AnomalyType
{
    BurstSpeed,
    BurstVolumePerMinute,
    StealthHourly,
    StealthDaily,
    StealthSustainedTrickle
}

public enum AiExecutionDevice
{
    Auto,
    GpuPreferred,
    NpuPreferred,
    CpuOnly
}

public enum AiBehaviorClass
{
    NormalInstall = 0,
    GameRequired = 1,
    NormalSystemOrCache = 2,
    AbnormalWear = 3,
    SuspiciousMalicious = 4
}

public class AiAssessment
{
    public AiBehaviorClass PredictedClass { get; init; }
    public float Confidence { get; init; }
    public int RecentDocumentCount { get; init; }
    public int RecentTempExecutableCount { get; init; }
    // Conservative policy thresholds, not calibrated probabilities.
    public bool HasRiskEvidence => RecentDocumentCount >= 4 || RecentTempExecutableCount >= 2;
    public bool IsUncertain => !float.IsFinite(Confidence) || Confidence < 0.75f ||
        (PredictedClass == AiBehaviorClass.SuspiciousMalicious &&
         (Confidence < 0.85f || !HasRiskEvidence || SignatureTrust != "Unsigned"));
    public bool CanEscalate => PredictedClass == AiBehaviorClass.SuspiciousMalicious &&
        !IsUncertain;
    public float[] Probabilities { get; init; } = new float[5];
    public float HabitAnomalyScore { get; init; }
    public string SignatureTrust { get; init; } = string.Empty;
    public string SignerName { get; init; } = string.Empty;
    public string ActiveBackend { get; init; } = string.Empty;
    public double InferenceMs { get; init; }
}

public class AppConfig
{
    // Burst write thresholds
    public double BurstSpeedMBps { get; set; } = 15.0;
    public int BurstDurationSeconds { get; set; } = 10;
    public double BurstPerMinuteMB { get; set; } = 150.0;

    // Stealth / sustained write thresholds ("溫水煮青蛙")
    public double StealthHourlyMB { get; set; } = 500.0;
    public double StealthDailyGB { get; set; } = 2.0;
    public double SustainedTrickleMBPerMin { get; set; } = 3.0;
    public int SustainedTrickleMinutes { get; set; } = 15;

    // Alert & UI behavior
    public bool EnableSmartFilter { get; set; } = true;
    public bool RecordRoutineWarningsOnly { get; set; } = true;
    public bool OnlyMonitorSsd { get; set; } = false;
    public bool EnableLocalAi { get; set; } = false;
    public AiExecutionDevice AiDevicePreference { get; set; } = AiExecutionDevice.Auto;
    public int AlertCooldownMinutes { get; set; } = 15;
    public bool EnableNotifications { get; set; } = true;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool StartMinimized { get; set; } = false;
    public bool StartWithWindows { get; set; } = false;
    public bool StartElevatedTask { get; set; } = false;
    public bool CheckUpdatesOnStartup { get; set; } = true;

    // Appearance & Custom Background (akry.st atmospheric HUD style)
    public string Language { get; set; } = "zh-TW";
    public bool UseBackgroundImage { get; set; } = true;
    public bool UseSoftwareRendering { get; set; }
    public string CustomBackgroundPath { get; set; } = string.Empty; // Empty => bundled default-bg.jpg
    public double BackgroundBlurRadius { get; set; } = 5.0;
    public double BackgroundScrimOpacity { get; set; } = 0.78;

    // Process names (case-insensitive, without .exe) excluded from anomaly alerts
    public List<string> Whitelist { get; set; } = new()
    {
        "SSDGuard"
    };
}

public enum WriteIntentKind
{
    Unknown,
    InstallerOrUpdate,
    UserDownloadOrMedia,
    LogOrTelemetry,
    CrashDump,
    DatabaseOrState,
    ReplayBuffer,
    ShaderCache,
    MemorySwap,
    SystemMetadataFlush,
    AppCacheOrTemp,
    AiWorkspaceOrPlugin,
    VirtualDiskOrContainer
}

public class FileWriteStat
{
    public string FilePath { get; set; } = string.Empty;
    public long TotalBytes { get; set; }
    public long RecentBytes { get; set; }
    public long WriteCount { get; set; }
    public DateTime LastWriteTime { get; set; }
    public WriteIntentKind IntentKind { get; set; } = WriteIntentKind.Unknown;
    public string IntentLabel { get; set; } = string.Empty;
    public string IntentReason { get; set; } = string.Empty;
}

public class DiagnosisResult
{
    public string Category { get; set; } = "一般異常寫入";
    public string Title { get; set; } = string.Empty;
    public string RootCauseSummary { get; set; } = string.Empty;
    public List<string> Countermeasures { get; set; } = new();
    public List<string> PathSignals { get; set; } = new();
    public bool IsCriticalSystemProcess { get; set; }
}

public class AnomalyAlert
{
    public string BehaviorKey { get; set; } = "";
    public long ImageStamp { get; set; }
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public DateTime Timestamp { get; set; } = DateTime.Now;
    public string ProcessName { get; set; } = string.Empty;
    public int Pid { get; set; }
    public string ExecutablePath { get; set; } = string.Empty;
    public AnomalyType AnomalyType { get; set; }
    public AlertSeverity Severity { get; set; } = AlertSeverity.Warning;
    public string TriggerReason { get; set; } = string.Empty;
    public double CurrentSpeedMBps { get; set; }
    public double Last1MinMB { get; set; }
    public double Last1HourMB { get; set; }
    public double TodayTotalMB { get; set; }
    public List<FileWriteStat> TopFiles { get; set; } = new();
    public DiagnosisResult Diagnosis { get; set; } = new();
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AiAssessment? AiVerdict { get; set; }
    public bool Acknowledged { get; set; }
}

public class DailyProcessSummary
{
    public string ProcessName { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;
    public long TotalBytes { get; set; }
    public int AnomalyCount { get; set; }
    public DateTime LastSeen { get; set; }
    public List<string> TopPaths { get; set; } = new();
}

public class ProcessBaselineStat
{
    public int SampleDays { get; set; }
    public double MeanDailyMB { get; set; }
    public double M2DailyMB { get; set; }
    public List<double> DailySamples { get; set; } = new();
    public double PendingPeakMB { get; set; }
    public bool FreezeToday { get; set; }
    public string ImagePath { get; set; } = "";
    public long ImageStamp { get; set; }
    public DateTime ObserveUntilUtc { get; set; }
    public bool SmartTrust { get; set; }
    public Dictionary<string, string> Feedback { get; set; } = new();
    public double PeakHourlyMB { get; set; }
}

public class HistoryStore
{
    public Dictionary<string, DateTime> SnoozesUtc { get; set; } = new();
    public string DateKey { get; set; } = DateTime.Now.ToString("yyyy-MM-dd");
    public Dictionary<string, DailyProcessSummary> TodayProcesses { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, long> DailyTotalBytesByDate { get; set; } = new();
    public Dictionary<string, ProcessBaselineStat> ProcessBaselines { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<AnomalyAlert> RecentAlerts { get; set; } = new();
}
