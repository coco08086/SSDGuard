using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;
using Microsoft.Win32;
using SSDGuard.Models;
using SSDGuard.Native;

namespace SSDGuard.Services;

public sealed record HardwareAcceleratorInfo(
    int DxgiIndex,
    string Name,
    ulong DedicatedVramBytes,
    bool IsNpu,
    bool SupportsDirectMl);

/// <summary>
/// Built-in zero-dependency local ONNX Runtime DirectML inference service.
/// Supports Auto (GPU -> NPU -> CPU), GPU Preferred, NPU Preferred, and CPU Only modes,
/// and releases the ONNX session immediately when disabled.
/// </summary>
public sealed class LocalAiInferenceService : IDisposable
{
    private const int DXGI_ERROR_NOT_FOUND = unchecked((int)0x887A0002);
    private const uint DXGI_ADAPTER_FLAG_SOFTWARE = 2;

    private static readonly Guid IID_IDXGIFactory1 = new("770aae78-f26f-4dba-a829-253c83d1b387");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DXGI_ADAPTER_DESC1
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string Description;
        public uint VendorId;
        public uint DeviceId;
        public uint SubSysId;
        public uint Revision;
        public UIntPtr DedicatedVideoMemory;
        public UIntPtr DedicatedSystemMemory;
        public UIntPtr SharedSystemMemory;
        public long AdapterLuid;
        public uint Flags;
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate uint ReleaseDelegate(IntPtr self);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int EnumAdapters1Delegate(IntPtr factory, uint adapter, out IntPtr ppAdapter);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetDesc1Delegate(IntPtr adapter, out DXGI_ADAPTER_DESC1 pDesc);

    [DllImport("dxgi.dll", ExactSpelling = true)]
    private static extern int CreateDXGIFactory1(ref Guid riid, out IntPtr ppFactory);

    private readonly object _sessionLock = new();
    private readonly bool _usesCustomPath;
    private InferenceSession? _session;
    private double _totalInferenceMs;
    private bool _disposed;

    public IReadOnlyList<HardwareAcceleratorInfo> DetectedAccelerators { get; }
    public bool IsEnabled { get; private set; }
    public bool IsLoaded { get; private set; }
    public bool NeedsModelDownload { get; private set; }
    public AiExecutionDevice ConfiguredPreference { get; private set; } = AiExecutionDevice.Auto;
    public string ActiveBackendCode { get; private set; } = "Disabled"; // Disabled, DirectML-GPU, DirectML-NPU, CPU, NotDownloaded
    public string ActiveDeviceName { get; private set; } = string.Empty;
    public string ActiveBackendDescription { get; private set; } = "Disabled";
    public string LastError { get; private set; } = string.Empty;
    public double LastInferenceMs { get; private set; }
    public double AverageInferenceMs => TotalInferenceCount > 0 ? Math.Round(_totalInferenceMs / TotalInferenceCount, 3) : 0;
    public long TotalInferenceCount { get; private set; }
    public long ModelSizeBytes { get; private set; }
    public string ModelPath { get; }
    public bool IsModelDownloaded => _usesCustomPath ? File.Exists(ModelPath) : AiModelManager.IsModelDownloaded(ModelPath);

    public LocalAiInferenceService(string? customModelPath = null)
    {
        _usesCustomPath = !string.IsNullOrWhiteSpace(customModelPath);
        ModelPath = _usesCustomPath
            ? customModelPath!
            : AiModelManager.GetLocalModelPath();

        if (File.Exists(ModelPath))
        {
            try { ModelSizeBytes = new FileInfo(ModelPath).Length; } catch { }
        }
        else
        {
            ModelSizeBytes = AiModelManager.ExpectedSizeBytes;
        }

        DetectedAccelerators = DetectHardwareAccelerators();
    }

    /// <summary>
    /// Predicts which execution tier ("DirectML-GPU", "DirectML-NPU", or "CPU") will be used
    /// for a given preference so Settings can preview accurate performance cost before downloading.
    /// </summary>
    public string PredictBackendTier(AiExecutionDevice preference)
    {
        if (IsLoaded) return ActiveBackendCode;
        var cands = BuildDirectMlCandidates(preference);
        if (cands.Count == 0) return "CPU";
        return cands[0].IsNpu ? "DirectML-NPU" : "DirectML-GPU";
    }

    public string GetHardwareSummary()
    {
        var parts = new List<string>();
        var gpus = DetectedAccelerators.Where(a => !a.IsNpu && a.SupportsDirectMl).ToList();
        var npus = DetectedAccelerators.Where(a => a.IsNpu).ToList();

        if (gpus.Count > 0)
            parts.Add("GPU: " + string.Join(", ", gpus.Select(g => g.Name)));
        if (npus.Count > 0)
            parts.Add("NPU: " + string.Join(", ", npus.Select(n => n.SupportsDirectMl ? n.Name : $"{n.Name} (PnP)")));
        else
            parts.Add("NPU: —");

        parts.Add("CPU: ONNX Runtime");
        return string.Join("  |  ", parts);
    }

    public bool Configure(bool enabled, AiExecutionDevice preference)
    {
        lock (_sessionLock)
        {
            if (_disposed) return false;

            if (!enabled)
            {
                DisposeSessionLocked();
                IsEnabled = false;
                IsLoaded = false;
                NeedsModelDownload = false;
                ConfiguredPreference = preference;
                ActiveBackendCode = "Disabled";
                ActiveDeviceName = string.Empty;
                ActiveBackendDescription = "Disabled";
                LastError = string.Empty;
                return true;
            }

            // Avoid unnecessary session recreation if already loaded with same preference
            if (IsEnabled && IsLoaded && ConfiguredPreference == preference && _session != null)
                return true;

            DisposeSessionLocked();
            IsEnabled = true;
            ConfiguredPreference = preference;
            LastError = string.Empty;

            if (!File.Exists(ModelPath))
            {
                IsLoaded = false;
                NeedsModelDownload = true;
                ActiveBackendCode = "NotDownloaded";
                ActiveDeviceName = string.Empty;
                ActiveBackendDescription = "Not downloaded";
                LastError = $"ONNX model not downloaded at {ModelPath}";
                return false;
            }

            NeedsModelDownload = false;
            try { ModelSizeBytes = new FileInfo(ModelPath).Length; } catch { }

            // Build ordered DirectML candidate list based on user preference
            var candidates = BuildDirectMlCandidates(preference);

            foreach (var cand in candidates)
            {
                try
                {
                    var opts = new SessionOptions
                    {
                        EnableMemoryPattern = false,
                        ExecutionMode = ExecutionMode.ORT_SEQUENTIAL,
                        GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL,
                        IntraOpNumThreads = 1,
                        InterOpNumThreads = 1
                    };
                    opts.AppendExecutionProvider_DML(cand.DxgiIndex);

                    var session = new InferenceSession(ModelPath, opts);
                    _session = session;
                    IsLoaded = true;
                    ActiveBackendCode = cand.IsNpu ? "DirectML-NPU" : "DirectML-GPU";
                    ActiveDeviceName = cand.Name;
                    ActiveBackendDescription = $"DirectML · {cand.Name}";
                    return true;
                }
                catch (Exception ex)
                {
                    LastError = $"DirectML ({cand.Name}) fallback: {ex.Message}";
                }
            }

            // CPU Execution Provider (either explicitly chosen or clean fallback)
            try
            {
                var cpuOpts = new SessionOptions
                {
                    GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL,
                    IntraOpNumThreads = 1,
                    InterOpNumThreads = 1
                };
                _session = new InferenceSession(ModelPath, cpuOpts);
                IsLoaded = true;
                ActiveBackendCode = "CPU";
                ActiveDeviceName = "CPU";
                ActiveBackendDescription = "CPU (ONNX Runtime)";
                return true;
            }
            catch (Exception ex)
            {
                IsLoaded = false;
                ActiveBackendCode = "Error";
                ActiveBackendDescription = "Init failed";
                LastError = ex.Message;
                return false;
            }
        }
    }

    public AiAssessment? Evaluate(
        string processName,
        string executablePath,
        IReadOnlyList<FileWriteStat> files,
        double speedMBps,
        double writeOpsPerSec,
        double last1MinMB,
        double last1HourMB,
        double todayGB,
        int consecutiveTrickleMinutes,
        HistoryStore? history,
        SignatureInfo? signatureOverride = null)
    {
        if (!IsEnabled || !IsLoaded) return null;

        var (features, sig, habitScore, docs, drops) = AiFeatureExtractor.Extract(
            processName, executablePath, files,
            speedMBps, writeOpsPerSec, last1MinMB, last1HourMB, todayGB,
            consecutiveTrickleMinutes, history, signatureOverride);

        return EvaluateFeatures(features, sig, habitScore, docs, drops);
    }

    public AiAssessment? EvaluateFeatures(float[] features, SignatureInfo sig, float habitScore, int docs = 0, int drops = 0)
    {
        if (features.Length != AiFeatureExtractor.FeatureCount)
            return null;

        lock (_sessionLock)
        {
            if (_disposed || !IsEnabled || !IsLoaded || _session == null)
                return null;

            try
            {
                var sw = Stopwatch.StartNew();
                var tensor = new DenseTensor<float>(features, new[] { 1, AiFeatureExtractor.FeatureCount });
                var inputs = new List<NamedOnnxValue>(1)
                {
                    NamedOnnxValue.CreateFromTensor("features", tensor)
                };

                using var results = _session.Run(inputs);
                var raw = results.First().AsEnumerable<float>().ToArray();
                sw.Stop();

                if (raw.Length < 5) return null;

                var probs = new float[5];
                int bestIdx = 0;
                float bestProb = -1f;
                for (int i = 0; i < 5; i++)
                {
                    probs[i] = float.IsFinite(raw[i]) ? Math.Clamp(raw[i], 0f, 1f) : 0f;
                    if (probs[i] > bestProb)
                    {
                        bestProb = probs[i];
                        bestIdx = i;
                    }
                }

                LastInferenceMs = Math.Round(sw.Elapsed.TotalMilliseconds, 3);
                _totalInferenceMs += sw.Elapsed.TotalMilliseconds;
                TotalInferenceCount++;

                return new AiAssessment
                {
                    PredictedClass = (AiBehaviorClass)bestIdx,
                    RecentDocumentCount = docs,
                    RecentTempExecutableCount = drops,
                    Confidence = bestProb,
                    Probabilities = probs,
                    HabitAnomalyScore = habitScore,
                    SignatureTrust = sig.Trust.ToString(),
                    SignerName = sig.SignerName,
                    ActiveBackend = ActiveBackendDescription,
                    InferenceMs = LastInferenceMs
                };
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                return null;
            }
        }
    }

    private List<HardwareAcceleratorInfo> BuildDirectMlCandidates(AiExecutionDevice preference)
    {
        if (preference == AiExecutionDevice.CpuOnly)
            return new List<HardwareAcceleratorInfo>();

        var dmlGpus = DetectedAccelerators
            .Where(a => a.SupportsDirectMl && !a.IsNpu)
            .OrderByDescending(a => a.DedicatedVramBytes)
            .ThenBy(a => a.DxgiIndex)
            .ToList();

        var dmlNpus = DetectedAccelerators
            .Where(a => a.SupportsDirectMl && a.IsNpu)
            .OrderBy(a => a.DxgiIndex)
            .ToList();

        var ordered = new List<HardwareAcceleratorInfo>();
        switch (preference)
        {
            case AiExecutionDevice.Auto:
                // User requested: GPU first -> NPU -> CPU
                ordered.AddRange(dmlGpus);
                ordered.AddRange(dmlNpus);
                break;
            case AiExecutionDevice.GpuPreferred:
                ordered.AddRange(dmlGpus);
                break;
            case AiExecutionDevice.NpuPreferred:
                ordered.AddRange(dmlNpus);
                ordered.AddRange(dmlGpus);
                break;
        }

        return ordered;
    }

    private static List<HardwareAcceleratorInfo> DetectHardwareAccelerators()
    {
        var list = new List<HardwareAcceleratorInfo>();

        // 1. Enumerate DXGI hardware adapters (exact DirectML device ordinals)
        IntPtr factoryPtr = IntPtr.Zero;
        try
        {
            Guid iid = IID_IDXGIFactory1;
            int hr = CreateDXGIFactory1(ref iid, out factoryPtr);
            if (hr == 0 && factoryPtr != IntPtr.Zero)
            {
                IntPtr factoryVtbl = Marshal.ReadIntPtr(factoryPtr);
                var enumAdapters1 = Marshal.GetDelegateForFunctionPointer<EnumAdapters1Delegate>(
                    Marshal.ReadIntPtr(factoryVtbl, 12 * IntPtr.Size));

                for (uint idx = 0; idx < 16; idx++)
                {
                    int ehr = enumAdapters1(factoryPtr, idx, out IntPtr adapterPtr);
                    if (ehr == DXGI_ERROR_NOT_FOUND || adapterPtr == IntPtr.Zero)
                        break;

                    try
                    {
                        if (ehr == 0)
                        {
                            IntPtr adapterVtbl = Marshal.ReadIntPtr(adapterPtr);
                            var getDesc1 = Marshal.GetDelegateForFunctionPointer<GetDesc1Delegate>(
                                Marshal.ReadIntPtr(adapterVtbl, 10 * IntPtr.Size));

                            if (getDesc1(adapterPtr, out var desc) == 0)
                            {
                                bool isSoftware = (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0 ||
                                                  desc.Description.Contains("Basic Render", StringComparison.OrdinalIgnoreCase);
                                if (!isSoftware && !string.IsNullOrWhiteSpace(desc.Description))
                                {
                                    string cleanName = desc.Description.Trim();
                                    bool isNpu = IsNpuName(cleanName);
                                    ulong vram = desc.DedicatedVideoMemory.ToUInt64();
                                    int existingIdx = list.FindIndex(a =>
                                        a.SupportsDirectMl && a.IsNpu == isNpu &&
                                        a.Name.Equals(cleanName, StringComparison.OrdinalIgnoreCase));
                                    if (existingIdx < 0)
                                    {
                                        list.Add(new HardwareAcceleratorInfo(
                                            (int)idx,
                                            cleanName,
                                            vram,
                                            isNpu,
                                            SupportsDirectMl: true));
                                    }
                                    else if (vram > list[existingIdx].DedicatedVramBytes)
                                    {
                                        list[existingIdx] = new HardwareAcceleratorInfo(
                                            (int)idx,
                                            cleanName,
                                            vram,
                                            isNpu,
                                            SupportsDirectMl: true);
                                    }
                                }
                            }
                        }
                    }
                    finally
                    {
                        ReleaseComObject(adapterPtr);
                    }
                }
            }
        }
        catch
        {
            // Non-fatal: falls back to CPU
        }
        finally
        {
            ReleaseComObject(factoryPtr);
        }

        // 2. Also detect PnP ComputeAccelerator (NPU) devices from registry for visibility
        try
        {
            using var clsKey = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\Class\{f01a9d53-3ff6-48d2-9f97-c8a7004be10c}");
            if (clsKey != null)
            {
                foreach (string subName in clsKey.GetSubKeyNames())
                {
                    if (subName.Length != 4 || !char.IsDigit(subName[0])) continue;
                    using var devKey = clsKey.OpenSubKey(subName);
                    string? desc = devKey?.GetValue("DriverDesc") as string;
                    if (string.IsNullOrWhiteSpace(desc)) continue;
                    string clean = desc.Trim();
                    if (!list.Any(a => a.Name.Equals(clean, StringComparison.OrdinalIgnoreCase)))
                    {
                        list.Add(new HardwareAcceleratorInfo(-1, clean, 0, IsNpu: true, SupportsDirectMl: false));
                    }
                }
            }
        }
        catch
        {
            // Non-fatal
        }

        return list;
    }

    private static bool IsNpuName(string name)
    {
        return name.Contains("NPU", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("Neural", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("AI Boost", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("Hexagon", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("Ryzen AI", StringComparison.OrdinalIgnoreCase);
    }

    private static void ReleaseComObject(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero) return;
        try
        {
            IntPtr vtbl = Marshal.ReadIntPtr(ptr);
            var release = Marshal.GetDelegateForFunctionPointer<ReleaseDelegate>(
                Marshal.ReadIntPtr(vtbl, 2 * IntPtr.Size));
            release(ptr);
        }
        catch { }
    }

    private void DisposeSessionLocked()
    {
        try { _session?.Dispose(); } catch { }
        _session = null;
    }

    public void Dispose()
    {
        lock (_sessionLock)
        {
            if (_disposed) return;
            _disposed = true;
            DisposeSessionLocked();
            IsEnabled = false;
            IsLoaded = false;
        }
    }
}
