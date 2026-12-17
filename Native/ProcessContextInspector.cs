using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace SSDGuard.Native;

/// <summary>
/// On-demand process context inspector (zero polling overhead):
/// - Reads full Command Line via Win32 NtQueryInformationProcess(ProcessCommandLineInformation = 60)
/// - Maps PID -> hosted Windows Service names (essential for svchost.exe / background services)
/// </summary>
public static class ProcessContextInspector
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int ProcessCommandLineInformation = 60;
    private const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    private const uint SERVICE_WIN32 = 0x00000030;
    private const uint SERVICE_ACTIVE = 0x00000001;
    private const int SC_ENUM_PROCESS_INFO = 0;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle, int processInformationClass,
        IntPtr processInformation, int processInformationLength,
        out int returnLength);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint dwAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool EnumServicesStatusEx(
        IntPtr hSCManager, int infoLevel, uint dwServiceType, uint dwServiceState,
        IntPtr lpServices, int cbBufSize, out int pcbBytesNeeded,
        out int lpServicesReturned, ref int lpResumeHandle, string? pszGroupName);

    [StructLayout(LayoutKind.Sequential)]
    private struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public int dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ENUM_SERVICE_STATUS_PROCESS
    {
        public IntPtr lpServiceName;
        public IntPtr lpDisplayName;
        public SERVICE_STATUS_PROCESS ServiceStatusProcess;
    }

    public static string TryGetCommandLine(int pid)
    {
        if (pid <= 4) return string.Empty;

        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return string.Empty;

        try
        {
            int bufSize = 4096;
            IntPtr buf = Marshal.AllocHGlobal(bufSize);
            try
            {
                int status = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, bufSize, out int needed);
                if (status != 0 && needed > bufSize && needed <= 65536)
                {
                    Marshal.FreeHGlobal(buf);
                    bufSize = needed + 64;
                    buf = Marshal.AllocHGlobal(bufSize);
                    status = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, bufSize, out _);
                }

                if (status != 0) return string.Empty;

                var us = Marshal.PtrToStructure<UNICODE_STRING>(buf);
                if (us.Length == 0 || us.Buffer == IntPtr.Zero) return string.Empty;
                return Marshal.PtrToStringUni(us.Buffer, us.Length / 2)?.Trim() ?? string.Empty;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        catch
        {
            return string.Empty;
        }
        finally
        {
            CloseHandle(h);
        }
    }

    public static List<string> TryGetHostedServices(int pid)
    {
        var results = new List<string>();
        if (pid <= 4) return results;

        IntPtr scm = OpenSCManager(null, null, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero) return results;

        try
        {
            int resume = 0;
            EnumServicesStatusEx(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                IntPtr.Zero, 0, out int bytesNeeded, out _, ref resume, null);

            if (bytesNeeded <= 0) return results;

            IntPtr buf = Marshal.AllocHGlobal(bytesNeeded);
            try
            {
                resume = 0;
                if (!EnumServicesStatusEx(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                    buf, bytesNeeded, out _, out int count, ref resume, null))
                    return results;

                int structSize = Marshal.SizeOf<ENUM_SERVICE_STATUS_PROCESS>();
                for (int i = 0; i < count; i++)
                {
                    IntPtr ptr = IntPtr.Add(buf, i * structSize);
                    var entry = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESS>(ptr);
                    if (entry.ServiceStatusProcess.dwProcessId == pid)
                    {
                        string svcName = Marshal.PtrToStringUni(entry.lpServiceName) ?? "";
                        string dispName = Marshal.PtrToStringUni(entry.lpDisplayName) ?? "";
                        if (!string.IsNullOrEmpty(svcName))
                        {
                            results.Add(string.IsNullOrEmpty(dispName) || dispName.Equals(svcName, StringComparison.OrdinalIgnoreCase)
                                ? svcName
                                : $"{svcName} ({dispName})");
                        }
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        catch { }
        finally
        {
            CloseServiceHandle(scm);
        }

        return results;
    }
}
