Add-Type -Namespace Win32 -Name Native -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Auto)]
public static extern IntPtr FindWindow(string lpClassName, string lpWindowName);
[DllImport("user32.dll", CharSet = CharSet.Auto)]
public static extern IntPtr FindWindowEx(IntPtr hwndParent, IntPtr hwndChildAfter, string lpszClass, string lpszWindow);
[DllImport("user32.dll")]
public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);
[DllImport("user32.dll")]
public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
'@
$defView = [IntPtr]::Zero
$progman = [Win32.Native]::FindWindow('Progman', $null)
if ($progman -ne [IntPtr]::Zero) {
    $defView = [Win32.Native]::FindWindowEx($progman, [IntPtr]::Zero, 'SHELLDLL_DefView', $null)
}
if ($defView -eq [IntPtr]::Zero) {
    $callback = [Win32.Native+EnumWindowsProc]{
        param($hwnd, $lparam)
        $child = [Win32.Native]::FindWindowEx($hwnd, [IntPtr]::Zero, 'SHELLDLL_DefView', $null)
        if ($child -ne [IntPtr]::Zero) {
            $script:defView = $child
            return $false
        }
        return $true
    }
    [Win32.Native]::EnumWindows($callback, [IntPtr]::Zero) | Out-Null
}
if ($defView -eq [IntPtr]::Zero) {
    'DEFVIEW_NOT_FOUND'
    exit 1
}
# WM_COMMAND 0x7402 toggles desktop icon visibility in Explorer
[Win32.Native]::SendMessage($defView, 0x0111, [IntPtr]0x7402, [IntPtr]::Zero) | Out-Null
Start-Sleep -Milliseconds 800
$path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
'HideIcons=' + (Get-ItemProperty -Path $path -Name HideIcons).HideIcons
