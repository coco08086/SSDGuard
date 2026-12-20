using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace SSDGuard.Native;

[StructLayout(LayoutKind.Sequential)]
public struct IO_COUNTERS
{
    public ulong ReadOperationCount;
    public ulong WriteOperationCount;
    public ulong OtherOperationCount;
    public ulong ReadTransferCount;
    public ulong WriteTransferCount;
    public ulong OtherTransferCount;
}

public static class Win32ProcessApi
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint PROCESS_SUSPEND_RESUME = 0x0800;
    private const uint PROCESS_SET_INFORMATION = 0x0200;
    private const int ProcessIoPriority = 33;
    private const string ElevatedTaskName = "SSDGuard_AutoStart";

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessIoCounters(IntPtr hProcess, out IO_COUNTERS lpIoCounters);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("ntdll.dll", SetLastError = false)]
    private static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll", SetLastError = false)]
    private static extern int NtResumeProcess(IntPtr processHandle);

    [DllImport("ntdll.dll", SetLastError = false)]
    private static extern int NtSetInformationProcess(
        IntPtr processHandle, int processInformationClass,
        ref int processInformation, int processInformationLength);

    [DllImport("psapi.dll", SetLastError = true)]
    private static extern bool EmptyWorkingSet(IntPtr hProcess);

    public static void TrimSelfMemory()
    {
        try
        {
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Optimized, blocking: false);
            using var proc = Process.GetCurrentProcess();
            EmptyWorkingSet(proc.Handle);
        }
        catch { }
    }

    public static bool IsRunningAsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool TryGetProcessIoCounters(int pid, out IO_COUNTERS counters, out string? executablePath, out long created)
    {
        created = 0;
        counters = default;
        executablePath = null;

        if (pid <= 4) return false;

        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return false;

        try
        {
            bool ok = GetProcessIoCounters(handle, out counters);
            if (ok)
            {
                if (!GetProcessTimes(handle, out created, out _, out _, out _)) created = 0;
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                if (QueryFullProcessImageName(handle, 0, sb, ref size))
                {
                    executablePath = sb.ToString();
                }
            }
            return ok;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static string? TryGetProcessPath(int pid)
    {
        if (pid == 4) return "Windows Kernel (System)";
        if (pid <= 0) return null;

        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return null;

        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            return QueryFullProcessImageName(handle, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    [DllImport("kernel32.dll")]
    private static extern bool GetProcessTimes(IntPtr handle, out long created, out long exited, out long kernel, out long user);

    [DllImport("kernel32.dll", EntryPoint = "TerminateProcess", SetLastError = true)]
    private static extern bool Terminate(IntPtr handle, uint exitCode);

    internal enum Operation { Suspend, Resume, LowerIo, Terminate }

    internal static long CreationTime(int pid)
    {
        if (pid <= 4) return 0;
        var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return 0;
        try { return GetProcessTimes(handle, out long time, out _, out _, out _) ? time : 0; }
        finally { CloseHandle(handle); }
    }

    internal static bool MatchesIdentity(IntPtr handle, Models.ProcessSnapshotView target, long expected)
    {
        if (!target.IsRunning || expected <= 0 || expected > target.SampleStarted ||
            !GetProcessTimes(handle, out long actual, out _, out _, out _) || actual != expected)
            return false;

        var image = new StringBuilder(32768);
        int size = image.Capacity;
        if (!QueryFullProcessImageName(handle, 0, image, ref size)) return false;
        string path = image.ToString();
        string name = System.IO.Path.GetFileNameWithoutExtension(path);
        return name.Equals(target.ProcessName, StringComparison.OrdinalIgnoreCase)
            && !Services.ProcessActionService.IsCriticalSystemProcess(name)
            && path.Equals(target.ExecutablePath, StringComparison.OrdinalIgnoreCase);
    }

    internal static (bool Success, string Message) Apply(Models.ProcessSnapshotView target, long expected, Operation action)
    {
        int pid = target.Pid;
        if (pid <= 4 || pid == Environment.ProcessId || Services.ProcessActionService.IsCriticalSystemProcess(target.ProcessName))
            return (false, "無法操作受保護的程序。");

        const uint processTerminate = 1;
        uint access = action switch
        {
            Operation.Terminate => processTerminate,
            Operation.LowerIo => PROCESS_SET_INFORMATION,
            _ => PROCESS_SUSPEND_RESUME
        };
        // Validate and act on the same kernel object even if Windows recycles the PID.
        var handle = OpenProcess(access | PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return (false, "程序已結束或權限不足。");
        try
        {
            if (!MatchesIdentity(handle, target, expected))
                return (false, "無法確認程序身分，請重新選取程序。");
            if (action == Operation.Terminate)
                return Terminate(handle, 1)
                    ? (true, $"已終止程序 {target.ProcessName} (PID {pid})。")
                    : (false, $"終止失敗 (Win32 {Marshal.GetLastWin32Error()})。");

            int priority = 0;
            int status = action switch
            {
                Operation.Suspend => NtSuspendProcess(handle),
                Operation.Resume => NtResumeProcess(handle),
                Operation.LowerIo => NtSetInformationProcess(handle, ProcessIoPriority, ref priority, sizeof(int)),
                _ => throw new ArgumentOutOfRangeException(nameof(action))
            };
            if (status != 0) return (false, $"操作失敗 (NTSTATUS: 0x{status:X8})。");
            return (true, action switch
            {
                Operation.Suspend => $"已暫停程序 (PID {pid})。",
                Operation.Resume => $"已恢復程序 (PID {pid})。",
                _ => Services.LocalizationService.T("IoPriorityLowered", pid)
            });
        }
        finally { CloseHandle(handle); }
    }

    public static bool IsElevatedTaskAutoStartEnabled()
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = $"/Query /TN \"{ElevatedTaskName}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            p?.WaitForExit(3000);
            return p?.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    public static (bool Success, string Message) SetElevatedTaskAutoStart(bool enabled)
    {
        try
        {
            if (enabled)
            {
                if (!IsRunningAsAdministrator())
                    return (false, Services.LocalizationService.T("ElevatedAutoStartNeedAdmin"));

                string exePath = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName ?? "";
                if (string.IsNullOrEmpty(exePath))
                    return (false, "SSDGuard executable path not found.");

                // Remove HKCU Run key so SSDGuard does not start twice
                SetAutoStart(false);

                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "schtasks.exe",
                    Arguments = $"/Create /TN \"{ElevatedTaskName}\" /TR \"\\\"{exePath}\\\" --minimized\" /SC ONLOGON /RL HIGHEST /F",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                p?.WaitForExit(5000);
                return p?.ExitCode == 0
                    ? (true, Services.LocalizationService.T("ElevatedAutoStartEnabled"))
                    : (false, $"schtasks failed (ExitCode {p?.ExitCode})");
            }
            else
            {
                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "schtasks.exe",
                    Arguments = $"/Delete /TN \"{ElevatedTaskName}\" /F",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                p?.WaitForExit(5000);
                return (true, Services.LocalizationService.T("ElevatedAutoStartDisabled"));
            }
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunValueName = "SSDGuard";

    public static bool IsAutoStartEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, false);
            return key?.GetValue(RunValueName) is string val && !string.IsNullOrWhiteSpace(val);
        }
        catch
        {
            return false;
        }
    }

    public static (bool Success, string Message) SetAutoStart(bool enabled)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, true);
            if (key == null) return (false, "無法存取 Windows 開機啟動登錄檔。");

            if (enabled)
            {
                string exePath = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName ?? "";
                if (string.IsNullOrEmpty(exePath))
                    return (false, "找不到 SSDGuard 執行檔路徑。");

                key.SetValue(RunValueName, $"\"{exePath}\" --minimized");
                return (true, "已開啟開機自動啟動（背景常駐模式）。");
            }
            else
            {
                key.DeleteValue(RunValueName, false);
                return (true, "已關閉開機自動啟動。");
            }
        }
        catch (Exception ex)
        {
            return (false, $"設定開機啟動失敗：{ex.Message}");
        }
    }
}
