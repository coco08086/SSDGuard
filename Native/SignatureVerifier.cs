using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace SSDGuard.Native;

public enum SignatureTrustLevel
{
    Unknown,
    Microsoft,
    TrustedVendor,
    OtherSigned,
    Unsigned
}

public readonly record struct SignatureInfo(SignatureTrustLevel Trust, string SignerName);

/// <summary>
/// Fast, cached, offline Authenticode digital signature verifier via Win32 WinVerifyTrust.
/// Never initiates network revocation lookups (WTD_REVOCATION_CHECK_NONE + WTD_CACHE_ONLY_URL_RETRIEVAL).
/// </summary>
public static class SignatureVerifier
{
    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x00000010;

    private static readonly Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private static readonly string[] TrustedVendorKeywords =
    [
        "NVIDIA", "Advanced Micro Devices", "AMD", "Intel", "Valve", "Steam",
        "Epic Games", "Discord", "Google", "Mozilla", "Brave", "Spotify",
        "Riot Games", "Electronic Arts", "VRChat", "Tencent", "Nordsec", "NordVPN",
        "JetBrains", "GitHub", "Docker", "OBS", "Adobe", "Realtek", "ASUSTeK",
        "MSI", "Gigabyte", "Logitech", "Razer", "Corsair", "SteelSeries", "Cloudflare"
    ];

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

    private static readonly ConcurrentDictionary<string, SignatureInfo> _cache = new(StringComparer.OrdinalIgnoreCase);

    public static SignatureInfo Verify(string? executablePath, string? processName = null)
    {
        if (string.Equals(processName, "System", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(processName, "Registry", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(processName, "Memory Compression", StringComparison.OrdinalIgnoreCase))
        {
            return new SignatureInfo(SignatureTrustLevel.Microsoft, "Microsoft Windows Kernel");
        }

        if (string.IsNullOrWhiteSpace(executablePath))
            return new SignatureInfo(SignatureTrustLevel.Unknown, string.Empty);

        if (_cache.TryGetValue(executablePath, out var cached))
            return cached;

        var computed = VerifyUncached(executablePath);
        if (_cache.Count > 1024) _cache.Clear();
        _cache[executablePath] = computed;
        return computed;
    }

    private static SignatureInfo VerifyUncached(string filePath)
    {
        try
        {
            if (!File.Exists(filePath))
                return new SignatureInfo(SignatureTrustLevel.Unknown, string.Empty);

            bool validSignature = VerifyAuthenticodeEmbedded(filePath);
            string signer = ExtractSignerCn(filePath);

            if (!validSignature)
            {
                // System binaries signed via Windows Catalog files (.cat) often have no embedded cert
                string lower = filePath.ToLowerInvariant();
                if (lower.StartsWith(@"c:\windows\system32\", StringComparison.Ordinal) ||
                    lower.StartsWith(@"c:\windows\syswow64\", StringComparison.Ordinal) ||
                    lower.StartsWith(@"c:\windows\winsxs\", StringComparison.Ordinal))
                {
                    return new SignatureInfo(SignatureTrustLevel.Microsoft, "Windows System (Catalog)");
                }
                return new SignatureInfo(SignatureTrustLevel.Unsigned, string.Empty);
            }

            if (signer.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
                return new SignatureInfo(SignatureTrustLevel.Microsoft, signer);

            foreach (string kw in TrustedVendorKeywords)
            {
                if (signer.Contains(kw, StringComparison.OrdinalIgnoreCase))
                    return new SignatureInfo(SignatureTrustLevel.TrustedVendor, signer);
            }

            return new SignatureInfo(SignatureTrustLevel.OtherSigned, signer);
        }
        catch
        {
            return new SignatureInfo(SignatureTrustLevel.Unknown, string.Empty);
        }
    }

    private static bool VerifyAuthenticodeEmbedded(string filePath)
    {
        var fileInfo = new WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
            pcwszFilePath = filePath
        };

        IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = pFile,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
            };

            Guid action = WinTrustActionGenericVerifyV2;
            int hr = WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            // Clean up state handle
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            return hr == 0;
        }
        finally
        {
            Marshal.FreeHGlobal(pFile);
        }
    }

    private static string ExtractSignerCn(string filePath)
    {
        try
        {
#pragma warning disable SYSLIB0057 // Authenticode PE embedded certificate extraction requires CreateFromSignedFile
            using var cert = X509Certificate.CreateFromSignedFile(filePath);
#pragma warning restore SYSLIB0057
            using var cert2 = new X509Certificate2(cert);
            string name = cert2.GetNameInfo(X509NameType.SimpleName, false);
            return string.IsNullOrWhiteSpace(name) ? cert2.Subject : name.Trim();
        }
        catch
        {
            return string.Empty;
        }
    }
}
