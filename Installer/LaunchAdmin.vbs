Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("Shell.Application")
exePath = fso.BuildPath(fso.GetParentFolderName(WScript.ScriptFullName), "SSDGuard.exe")
sh.ShellExecute exePath, "", "", "runas", 1
