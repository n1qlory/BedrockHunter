#Requires -RunAsAdministrator
# Read-only: explorer.exe strings + file-on-disk check + BAM last-run times. Made by n1qlory.
$ErrorActionPreference = 'Stop'
# '#Requires' is not enforced when run through Invoke-Expression, so check here
$identity = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run PowerShell or CMD as administrator.' }
if (-not [Environment]::Is64BitProcess) { throw 'Run this in 64-bit PowerShell.' }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
Add-Type -Namespace N1 -Name Dwm -MemberDefinition '[DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(System.IntPtr window, int attribute, ref int value, int size);'
$terms = 'bubbly', 'bubblyclient', 'bubbly.client', 'bubbly client', 'citron', 'citronlite', 'citron lite', 'citron-lite', 'nitr0', 'nitro client', 'horion'
$pattern = ($terms | ForEach-Object { [regex]::Escape($_) }) -join '|'
$pattern += '|(?<![a-z])torio|(?<![a-z])nyx'

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

public static class JarScan
{
    [StructLayout(LayoutKind.Sequential)]
    struct MBI { public IntPtr Base, AllocBase; public uint AllocProtect; public IntPtr Size; public uint State, Protect, Type; }

    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern IntPtr VirtualQueryEx(IntPtr p, IntPtr addr, out MBI info, IntPtr len);
    [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr p, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("ntdll.dll")] static extern int RtlGetCompressionWorkSpaceSize(ushort format, out uint buffer, out uint fragment);
    [DllImport("ntdll.dll")] static extern int RtlDecompressBufferEx(ushort format, byte[] dst, int dstSize, byte[] src, int srcSize, out int final, byte[] work);

    static bool Printable(int c) { return (c >= 0x20 && c <= 0x7E) || (c >= 0xA0 && c <= 0x24F); }

    static void Keep(StringBuilder s, Regex filter, HashSet<string> hits)
    {
        if (s.Length >= 5) { string v = s.ToString(); if (filter.IsMatch(v)) hits.Add(v.Trim()); }
        s.Length = 0;
    }

    static void Extract(byte[] b, int n, Regex filter, HashSet<string> hits)
    {
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < n; i++)                       // ASCII
        {
            if (b[i] >= 0x20 && b[i] <= 0x7E && s.Length < 2048) s.Append((char)b[i]);
            else Keep(s, filter, hits);
        }
        Keep(s, filter, hits);
        for (int start = 0; start < 2; start++)           // UTF-16LE, both alignments
        {
            for (int i = start; i + 1 < n; i += 2)
            {
                int c = b[i] | (b[i + 1] << 8);
                if (Printable(c) && s.Length < 2048) s.Append((char)c);
                else Keep(s, filter, hits);
            }
            Keep(s, filter, hits);
        }
    }

    public static string[] Buffer(byte[] data, string pattern)
    {
        HashSet<string> hits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Extract(data, data.Length, new Regex(pattern, RegexOptions.IgnoreCase), hits);
        return new List<string>(hits).ToArray();
    }

    public static string[] Process(int pid, string pattern)
    {
        IntPtr h = OpenProcess(0x0410, false, pid);       // QUERY_INFORMATION | VM_READ
        if (h == IntPtr.Zero) throw new Exception("OpenProcess failed, error " + Marshal.GetLastWin32Error());
        try
        {
            Regex filter = new Regex(pattern, RegexOptions.IgnoreCase);
            HashSet<string> hits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            byte[] buf = new byte[4 * 1024 * 1024];
            long addr = 0, total = 0;
            MBI m;
            while (VirtualQueryEx(h, new IntPtr(addr), out m, new IntPtr(Marshal.SizeOf(typeof(MBI)))) != IntPtr.Zero)
            {
                long b = m.Base.ToInt64(), size = m.Size.ToInt64();
                if (m.State == 0x1000 && (m.Protect & 0x101) == 0)   // committed, not NOACCESS/GUARD
                {
                    for (long off = 0; off < size; off += buf.Length - 8192)
                    {
                        IntPtr read;
                        long want = Math.Min(buf.Length, size - off);
                        if (!ReadProcessMemory(h, new IntPtr(b + off), buf, new IntPtr(want), out read)) continue;
                        total += read.ToInt64();
                        Extract(buf, (int)read.ToInt64(), filter, hits);
                    }
                }
                if (b + size <= addr) break;
                addr = b + size;
            }
            if (total == 0) throw new Exception("No memory could be read");
            return new List<string>(hits).ToArray();
        }
        finally { CloseHandle(h); }
    }

    public static byte[] Prefetch(byte[] raw)
    {
        if (raw.Length < 12 || raw[0] != 'M' || raw[1] != 'A' || raw[2] != 'M') return raw;
        ushort format = (ushort)(raw[3] & 0x0F);
        int skip = (raw[3] & 0x80) != 0 ? 12 : 8;
        byte[] dst = new byte[BitConverter.ToInt32(raw, 4)];
        byte[] src = new byte[raw.Length - skip];
        Array.Copy(raw, skip, src, 0, src.Length);
        uint ws, frag;
        if (RtlGetCompressionWorkSpaceSize(format, out ws, out frag) != 0) throw new Exception("Workspace query failed");
        int final;
        int status = RtlDecompressBufferEx(format, dst, dst.Length, src, src.Length, out final, new byte[ws]);
        if (status != 0) throw new Exception("Decompress failed 0x" + status.ToString("X8"));
        return dst;
    }
}
'@

Add-Type -Namespace N1 -Name Dos -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern uint QueryDosDevice(string name, System.Text.StringBuilder target, int max);'

# >>> helpers
function Get-PathsFromText([string]$text) {
    $clean = $text.Replace('\\', '\')
    [regex]::Matches($clean, '(?i)[a-z]:\\[^"<>|?*:]+?\.(exe|jar|dll|bin|txt|lnk|zip)(?![a-z0-9])') | ForEach-Object Value
}
function Convert-DevicePath([string]$path, $map) {
    foreach ($device in $map.Keys) {
        if ($path.StartsWith("$device\", [StringComparison]::OrdinalIgnoreCase)) { return $map[$device] + $path.Substring($device.Length) }
    }
    $path
}
# <<< helpers

function Get-DeviceMap {
    $map = @{}
    foreach ($d in [IO.DriveInfo]::GetDrives()) {
        $letter = $d.Name.Substring(0, 2)
        $sb = New-Object Text.StringBuilder 512
        if ([N1.Dos]::QueryDosDevice($letter, $sb, 512)) { $map[$sb.ToString()] = $letter }
    }
    $map
}
function Get-BamEntries {
    $map = Get-DeviceMap
    $roots = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings',
             'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings' | Where-Object { Test-Path $_ }
    if (-not $roots) { throw 'BAM registry key not found.' }
    foreach ($key in Get-ChildItem $roots) {
        foreach ($name in $key.GetValueNames()) {
            if ($name -notlike '\Device\*') { continue }
            $data = $key.GetValue($name)
            if ($data -isnot [byte[]] -or $data.Length -lt 8) { continue }
            [pscustomobject]@{
                Path    = Convert-DevicePath $name $map
                LastRun = [DateTime]::FromFileTime([BitConverter]::ToInt64($data, 0))
                User    = $key.PSChildName
            }
        }
    }
}
function Test-OnDisk([string]$path) {
    if ($path -notmatch '^[a-zA-Z]:\\') { return 'unknown' }
    if (Test-Path -LiteralPath $path) { 'YES' } else { 'NO' }
}

# >>> prefetch
function Read-PrefetchInfo([byte[]]$data) {
    # Windows 8.1 (26), 10 (30) and 11 (30/31) layouts
    if ($data.Length -lt 224 -or [Text.Encoding]::ASCII.GetString($data, 4, 4) -ne 'SCCA') { throw 'not a prefetch file' }
    $version = [BitConverter]::ToInt32($data, 0)
    if ($version -notin 26, 30, 31) { throw "unsupported prefetch version $version" }
    $name = [Text.Encoding]::Unicode.GetString($data, 16, 60).Split([char]0)[0]
    $runs = @(foreach ($n in 0..7) {
        $ticks = [BitConverter]::ToInt64($data, 128 + 8 * $n)
        if ($ticks -gt 0) { [DateTime]::FromFileTime($ticks) }
    })
    $countAt = 208
    if ($version -eq 31 -or ($version -eq 30 -and [BitConverter]::ToInt32($data, 84) -eq 296)) { $countAt = 200 }
    [pscustomobject]@{ Name = $name; Runs = $runs; Count = [BitConverter]::ToInt32($data, $countAt) }
}
# <<< prefetch

# >>> nitro
# Content checks: identify a client by what is inside the file, so name and icon do not matter
function Get-FileClient([string]$path) {
    $file = New-Object IO.FileInfo $path
    if (-not $file.Exists -or $file.Length -lt 100KB -or $file.Length -gt 60MB) { return '' }
    $b = [IO.File]::ReadAllBytes($path)
    if ($b[0] -ne 77 -or $b[1] -ne 90) { return '' }
    $stamp = [uint32]0
    $at = [BitConverter]::ToInt32($b, 60) + 8
    if ($at -gt 0 -and $at -lt $b.Length - 4) { $stamp = [BitConverter]::ToUInt32($b, $at) }
    $text = [Text.Encoding]::GetEncoding(28591).GetString($b)
    if ($stamp -eq 1490072900 -or $text.Contains('c210031420524c5200bb643ff409652a519f6e67')) { return 'Nitro' }
    # launcher and Lite first, then the specific tools, then the general Bubbly markers
    if ($stamp -eq 1790357677) { return 'Bubbly' }
    if ($stamp -eq 1798142616 -or $text.Contains('##citronlite')) { return 'Citron' }
    if ($stamp -eq 1792715801 -or $text.Contains('BubblyClicker.pdb')) { return 'Bubbly Clicker' }
    if ($stamp -eq 1797262804 -or $text.Contains('CitronMC/CitronSpoofer')) { return 'Citron Spoofer' }
    if ($stamp -eq 1798330670 -or $text.Contains("Use Citron's Reach & HitBox")) { return 'Paid Citron' }
    if ($stamp -eq 1797260235 -or $text.Contains('CitronV3Window')) { return 'Citron Clicker' }
    if ($stamp -eq 1798121174 -or $text.Contains('TorioGhost External') -or $text.Contains('Torio-Client-Updater')) { return 'Torio' }
    if ($stamp -eq 2551693415 -or $text.Contains('HorionInjector')) { return 'Horion' }
    if ($file.Name -eq 'Horion.dll') { return 'Horion' }
    # Nyx is packed: the DLL has its own '.nyx' section, the launcher keeps its name in the version details
    $header = $text.Substring(0, [Math]::Min(4096, $text.Length))
    if ($stamp -eq 1797821700 -or $header.Contains(".nyx`0`0`0`0") -or $text.Contains('Please dont reverse me uwu')) { return 'Nyx DLL' }
    if ($stamp -eq 1796946516 -or $text.Contains(("Nyx Launcher".ToCharArray() -join "`0"))) { return 'Nyx Launcher' }
    # Asteroid exports Meteor code, and those names stay readable despite the packer
    if ($stamp -eq 1796768969 -or $text.Contains('@modules@meteor@@')) { return 'Asteroid (Meteor)' }
    if ($text.Contains('.bubbly_') -or $text.Contains('BUBBLY-LAUNCH-V1')) { return 'Bubbly' }
    ''
}
function Get-ClientNames([string]$text) {
    if ($text -match 'bubbly') { 'Bubbly' }
    if ($text -match 'citron') { 'Citron' }
    if ($text -match 'nitr0|nitro client') { 'Nitro' }
    if ($text -match '(?<![a-z])torio') { 'Torio' }
    if ($text -match 'horion') { 'Horion' }
    if ($text -match '(?<![a-z])nyx') { 'Nyx' }
}
# <<< nitro

function New-Color($r, $g, $b) { [Drawing.Color]::FromArgb($r, $g, $b) }
Add-Type -Namespace N1 -Name Gdi -MemberDefinition '[DllImport("gdi32.dll", CharSet = CharSet.Unicode)] public static extern int AddFontResourceEx(string file, uint flags, System.IntPtr reserved);'
$fonts = New-Object Drawing.Text.PrivateFontCollection
foreach ($face in 'Regular', 'SemiBold') {
    try {
        $file = Join-Path $env:TEMP "Poppins-$face.ttf"
        if (-not (Test-Path $file)) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest "https://raw.githubusercontent.com/google/fonts/main/ofl/poppins/Poppins-$face.ttf" -OutFile $file -UseBasicParsing -TimeoutSec 10
        }
        $fonts.AddFontFile($file)
        [void][N1.Gdi]::AddFontResourceEx($file, 0x10, [IntPtr]::Zero)
    } catch { }
}
function New-Font($px, $style = 'Regular') {
    $family = 'Segoe UI'; $want = 'Poppins'; $draw = [Drawing.FontStyle]$style
    if ($style -eq 'Bold') { $want = 'Poppins SemiBold' }
    $own = $fonts.Families | Where-Object Name -eq $want | Select-Object -First 1
    if ($own) { $family = $own; $draw = [Drawing.FontStyle]::Regular }
    New-Object Drawing.Font $family, $px, $draw, ([Drawing.GraphicsUnit]::Pixel)
}
$white = [Drawing.Color]::White
$bg = New-Color 24 24 27; $panel = New-Color 33 33 38; $line = New-Color 48 48 55; $text = New-Color 228 228 232
$purple = New-Color 168 85 247; $soft = New-Color 196 167 255; $glow = New-Color 52 36 78; $grey = New-Color 140 140 150
$green = New-Color 74 222 128; $red = New-Color 248 113 113; $amber = New-Color 251 191 36

$script:data = @{ BAM = @(); Prefetch = @(); Files = @() }
$script:view = 'BAM'
# no file path when run from a link: fall back to the tool name
$ownName = if ($PSCommandPath) { [IO.Path]::GetFileNameWithoutExtension($PSCommandPath) } else { 'BedrockHunter' }
$columns = @{
    BAM      = 'Program', 'Client', 'Last run', 'This boot', 'File', 'Signature', 'Path'
    Prefetch = 'Program', 'Last run', 'Ago', 'This boot', 'Run count', 'Link', 'Prefetch file'
    Files    = 'Name', 'Client', 'File', 'Signature', 'Path', 'SHA256'
}

function New-FlatButton($label, $w, $back, $fore) {
    $b = New-Object Windows.Forms.Button -Property @{ Text = $label; Size = "$w,38"; FlatStyle = 'Flat'; BackColor = $back; ForeColor = $fore; Font = (New-Font 14 'Bold'); Cursor = 'Hand'; Margin = '0,0,10,0' }
    $b.FlatAppearance.BorderSize = 0
    $shape = New-Object Drawing.Drawing2D.GraphicsPath
    $shape.AddArc(0, 0, 18, 18, 180, 90); $shape.AddArc($w - 19, 0, 18, 18, 270, 90)
    $shape.AddArc($w - 19, 19, 18, 18, 0, 90); $shape.AddArc(0, 19, 18, 18, 90, 90)
    $shape.CloseFigure()
    $b.Region = New-Object Drawing.Region $shape
    Add-Hover $b
    $b
}
function New-Grid {
    $g = New-Object Windows.Forms.DataGridView -Property @{ Dock = 'Fill'; ReadOnly = $true; AllowUserToAddRows = $false; AllowUserToResizeRows = $false; RowHeadersVisible = $false; AutoSizeColumnsMode = 'Fill'; SelectionMode = 'FullRowSelect'; BackgroundColor = $bg; BorderStyle = 'None'; CellBorderStyle = 'SingleHorizontal'; ColumnHeadersBorderStyle = 'Single'; GridColor = $line; EnableHeadersVisualStyles = $false; ColumnHeadersHeightSizeMode = 'DisableResizing'; ColumnHeadersHeight = 34; ClipboardCopyMode = 'EnableAlwaysIncludeHeaderText' }
    $g.RowTemplate.Height = 32
    $g.DefaultCellStyle.Padding = '6,0,6,0'
    $g.ColumnHeadersDefaultCellStyle.Padding = '6,0,6,0'
    $g.DefaultCellStyle.BackColor = $bg
    $g.DefaultCellStyle.ForeColor = $text
    $g.DefaultCellStyle.SelectionBackColor = New-Color 88 50 140
    $g.DefaultCellStyle.SelectionForeColor = $white
    $g.ColumnHeadersDefaultCellStyle.BackColor = $panel
    $g.ColumnHeadersDefaultCellStyle.SelectionBackColor = $panel
    $g.ColumnHeadersDefaultCellStyle.ForeColor = $soft
    $g.ColumnHeadersDefaultCellStyle.Font = New-Font 13 'Bold'
    $g.RowTemplate.Height = 36
    $g
}
function New-AppIcon {
    # Uses your own icon.png placed next to the script, otherwise draws a magnifier
    $bitmap = New-Object Drawing.Bitmap 64, 64
    $g = [Drawing.Graphics]::FromImage($bitmap)
    $g.SmoothingMode = 'AntiAlias'
    $g.InterpolationMode = 'HighQualityBicubic'
    $custom = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'icon.png' } else { '' }
    $drawn = $false
    if ($custom -and (Test-Path -LiteralPath $custom)) {
        try {
            $image = [Drawing.Image]::FromFile($custom)
            $g.DrawImage($image, 0, 0, 64, 64)
            $image.Dispose()
            $drawn = $true
        } catch { Write-Warning "icon.png could not be loaded: $($_.Exception.Message)" }
    }
    if (-not $drawn) {
        $back = New-Object Drawing.SolidBrush $purple
        $g.FillEllipse($back, 1, 1, 62, 62)
        $pen = New-Object Drawing.Pen $white, 6
        $pen.StartCap = 'Round'; $pen.EndCap = 'Round'
        $g.DrawEllipse($pen, 16, 15, 24, 24)
        $g.DrawLine($pen, 37, 36, 48, 47)
        $back.Dispose(); $pen.Dispose()
    }
    $g.Dispose()
    $icon = [Drawing.Icon]::FromHandle($bitmap.GetHicon())
    $bitmap.Dispose()
    $icon
}
$script:icons = @{}; $script:signs = @{}
function Get-FileIcon([string]$path) {
    if (-not $script:icons.ContainsKey($path)) {
        $image = [Drawing.SystemIcons]::Application.ToBitmap()
        try { if (Test-Path -LiteralPath $path -PathType Leaf) { $image = [Drawing.Icon]::ExtractAssociatedIcon($path).ToBitmap() } } catch { }
        $script:icons[$path] = $image
    }
    $script:icons[$path]
}
function Get-Sign([string]$path) {
    if ($path -notmatch '\.(exe|dll)$' -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return '-' }
    if (-not $script:signs.ContainsKey($path)) {
        $state = 'Unknown'
        try {
            $status = [string](Get-AuthenticodeSignature -LiteralPath $path).Status
            if ($status -eq 'Valid') { $state = 'Signed' } elseif ($status -eq 'NotSigned') { $state = 'Unsigned' } else { $state = 'Invalid' }
        } catch { }
        $script:signs[$path] = $state
    }
    $script:signs[$path]
}
function Get-Found([string]$path) {
    switch (Test-OnDisk $path) { 'YES' { 'Found' } 'NO' { 'Not found' } default { 'Unknown' } }
}
function Get-Ago([DateTime]$time) {
    $span = [DateTime]::Now - $time
    if ($span.TotalMinutes -lt 60) { return '{0} min ago' -f [int][Math]::Floor($span.TotalMinutes) }
    if ($span.TotalHours -lt 24) { return '{0} h {1} min ago' -f $span.Hours, $span.Minutes }
    '{0} days ago' -f $span.Days
}
function Show-History($item) {
    $runList.Items.Clear()
    $historyTitle.Text = 'Run history: click a program above'
    if (-not $item -or -not $item.Runs) { return }
    $historyTitle.Text = "Run history: $($item.Cells[0])  (last $($item.Runs.Count) recorded)"
    $number = 0
    foreach ($run in $item.Runs) {
        $number++
        $entry = New-Object Windows.Forms.ListViewItem ([string]$number)
        $mark = 'no'
        if ($run -ge $script:boot) { $mark = 'YES'; $entry.BackColor = $glow }
        [void]$entry.SubItems.AddRange([string[]]@($run.ToString('dddd, dd MMM yyyy'), $run.ToString('HH:mm:ss'), (Get-Ago $run), $mark))
        [void]$runList.Items.Add($entry)
    }
}
# >>> recover
# carve BAM values out of a raw registry hive, including ones no longer in the live key
function Find-BamRecords([byte[]]$b, [bool]$isHive) {
    $t = [Text.Encoding]::GetEncoding(28591).GetString($b)
    $i = $t.IndexOf('\Device\', [StringComparison]::Ordinal)
    while ($i -ge 0) {
        $v = $i - 20
        if ($v -ge 0 -and $t[$v] -eq 'v' -and $t[$v + 1] -eq 'k') {
            $len = [BitConverter]::ToUInt16($b, $v + 2)
            if ($len -ge 8 -and $len -le 520 -and $i + $len -le $b.Length) {
                $time = $null
                $data = 4096 + [long][BitConverter]::ToUInt32($b, $v + 8) + 4
                if ($isHive -and [BitConverter]::ToUInt32($b, $v + 4) -eq 24 -and $data + 8 -le $b.Length) {
                    $ticks = [BitConverter]::ToInt64($b, [int]$data)
                    if ($ticks -gt 130000000000000000 -and $ticks -lt 160000000000000000) { $time = [DateTime]::FromFileTime($ticks) }
                }
                [pscustomobject]@{ Name = $t.Substring($i, $len); Time = $time }
            }
        }
        $i = $t.IndexOf('\Device\', $i + 8, [StringComparison]::Ordinal)
    }
}
# <<< recover
function Get-DeletedBam {
    $map = Get-DeviceMap
    $live = @{}
    foreach ($e in Get-BamEntries) { $live[$e.Path] = $true }
    $temp = Join-Path $env:TEMP "bh_$PID"
    [void](New-Item -ItemType Directory -Force $temp)
    $found = @{}; $copied = 0
    try {
        foreach ($name in 'SYSTEM', 'SYSTEM.LOG1', 'SYSTEM.LOG2') {
            $copy = Join-Path $temp $name
            # a shadow copy keeps the raw bytes of removed values ('reg save' would drop them)
            & "$env:SystemRoot\System32\esentutl.exe" /y /vss "$env:SystemRoot\System32\config\$name" /d $copy | Out-Null
            if (-not (Test-Path $copy)) { continue }
            $copied++
            foreach ($r in Find-BamRecords ([IO.File]::ReadAllBytes($copy)) ($name -eq 'SYSTEM')) {
                $path = Convert-DevicePath $r.Name $map
                if ($live.ContainsKey($path)) { continue }
                if (-not $found.ContainsKey($path) -or $r.Time) { $found[$path] = $r.Time }
            }
        }
    } finally { Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue }
    if (-not $copied) { throw 'Could not copy the SYSTEM hive (esentutl /vss failed).' }
    foreach ($p in $found.Keys) { [pscustomobject]@{ Path = $p; Time = $found[$p] } }
}

# animation: one timer drives hover fades and switches
$script:anim = @{}; $script:rest = @{}
$timer = New-Object Windows.Forms.Timer -Property @{ Interval = 15 }
$timer.Add_Tick({
    foreach ($key in @($script:anim.Keys)) {
        $a = $script:anim[$key]
        $a.At = [Math]::Min(1.0, $a.At + 0.14)
        & $a.Step $a
        if ($a.At -ge 1) { $script:anim.Remove($key) }
    }
    if (-not $script:anim.Count) { $timer.Stop() }
})
function Start-Anim($key, $data) { $data.At = 0.0; $script:anim[$key] = $data; $timer.Start() }
function Mix($a, $b, $t) { New-Color ([int]($a.R + ($b.R - $a.R) * $t)) ([int]($a.G + ($b.G - $a.G) * $t)) ([int]($a.B + ($b.B - $a.B) * $t)) }
function Add-Hover($button) {
    $button.FlatAppearance.MouseOverBackColor = [Drawing.Color]::Empty
    $button.Add_MouseEnter({ param($s, $ev)
        # Tag holds the tab name, so keep the resting colour somewhere else
        if (-not $script:rest.ContainsKey($s)) { $script:rest[$s] = $s.BackColor }
        Start-Anim $s.GetHashCode() @{ C = $s; From = $s.BackColor; To = (Mix $script:rest[$s] ([Drawing.Color]::White) 0.18); Step = { param($a) $a.C.BackColor = Mix $a.From $a.To $a.At } }
    })
    $button.Add_MouseLeave({ param($s, $ev)
        $base = $script:rest[$s]; $script:rest.Remove($s)
        if ($s.Tag) { $base = $panel; if ($s.Tag -eq $script:view) { $base = $purple } }
        Start-Anim $s.GetHashCode() @{ C = $s; From = $s.BackColor; To = $base; Step = { param($a) $a.C.BackColor = Mix $a.From $a.To $a.At } }
    })
}
function New-Switch($label, $on) {
    $c = New-Object Windows.Forms.CheckBox -Property @{ Text = $label; AutoSize = $false; Size = '180,28'; Checked = $on; Margin = '18,0,0,0'; Cursor = 'Hand' }
    $c.Tag = [double]([int]$on)
    $c.Add_Paint({ param($s, $ev)
        $g = $ev.Graphics; $g.Clear($bg); $g.SmoothingMode = 'AntiAlias'
        $pill = New-Object Drawing.Drawing2D.GraphicsPath
        $pill.AddArc(1, 5, 18, 18, 90, 180); $pill.AddArc(23, 5, 18, 18, 270, 180); $pill.CloseFigure()
        $fill = New-Object Drawing.SolidBrush (Mix $line $purple $s.Tag)
        $knob = New-Object Drawing.SolidBrush $white
        $g.FillPath($fill, $pill)
        $g.FillEllipse($knob, [single](3 + 22 * $s.Tag), 7, 14, 14)
        [Windows.Forms.TextRenderer]::DrawText($g, $s.Text, $s.Font, (New-Object Drawing.Point 48, 4), $text)
        $fill.Dispose(); $knob.Dispose(); $pill.Dispose()
    })
    $c.Add_CheckedChanged({ param($s, $ev)
        Start-Anim $s.GetHashCode() @{ C = $s; From = [double]$s.Tag; To = [double]([int]$s.Checked); Step = { param($a) $a.C.Tag = $a.From + ($a.To - $a.From) * $a.At; $a.C.Invalidate() } }
    })
    $c
}
function Show-Fade($window) {
    $window.Opacity = 0
    $window.Add_Shown({ param($s, $ev) Start-Anim $s.GetHashCode() @{ C = $s; Step = { param($a) $a.C.Opacity = $a.At } } })
}
function New-Dialog($heading, $w, $h) {
    $d = New-Object Windows.Forms.Form -Property @{ Text = $heading; ClientSize = "$w,$h"; StartPosition = 'CenterParent'; BackColor = $bg; ForeColor = $text; Font = (New-Font 13); ShowInTaskbar = $false; MinimizeBox = $false; Icon = $form.Icon }
    $top = New-Object Windows.Forms.Label -Property @{ Dock = 'Top'; Height = 60; Text = "   $heading"; ForeColor = $purple; Font = (New-Font 22 'Bold'); TextAlign = 'MiddleLeft' }
    $d.Controls.Add($top)
    $d.Add_Shown({ param($s, $ev) Set-DarkTitle $s })
    Show-Fade $d
    $d
}
function Set-DarkTitle($window) {
    $caption = 0x1B1818; $captionText = 0xF755A8
    [void][N1.Dwm]::DwmSetWindowAttribute($window.Handle, 35, [ref]$caption, 4)
    [void][N1.Dwm]::DwmSetWindowAttribute($window.Handle, 36, [ref]$captionText, 4)
}
function Show-BamInfo {
    $bam = @($script:data.BAM)
    $d = New-Dialog 'BAM info' 560 450
    $cards = New-Object Windows.Forms.FlowLayoutPanel -Property @{ Dock = 'Top'; Height = 100; Padding = '20,4,0,0' }
    foreach ($c in @(@('Entries', $bam.Count), @('Since boot', @($bam | Where-Object { $_.Boot }).Count), @('Not found', @($bam | Where-Object { $_.Cells -contains 'Not found' }).Count))) {
        $cards.Controls.Add((New-Object Windows.Forms.Label -Property @{ Text = "$($c[1])`n$($c[0])"; Size = '164,84'; BackColor = $panel; ForeColor = $soft; Font = (New-Font 18 'Bold'); TextAlign = 'MiddleCenter'; Margin = '0,0,12,0' }))
    }
    $note = New-Object Windows.Forms.Label -Property @{ Dock = 'Fill'; Padding = '22,14,22,0'; Text = "BAM records when a program last ran.`n`n$([char]0x2022) Only the last run is kept, for roughly a week.`n`n$([char]0x2022) Windows removes old entries and missing files by itself.`n`n$([char]0x2022) USB and network programs may be absent.`n`n$([char]0x2022) Not found means moved, renamed or deleted.`n`n$([char]0x2022) Unsigned does not mean cheat." }
    $d.Controls.AddRange(@($cards, $note)); $note.BringToFront()
    [void]$d.ShowDialog($form); $d.Dispose()
}
function Show-DeletedBam {
    $status.Text = '    Recovering deleted BAM entries, this can take a minute...'; $status.Refresh()
    try { $rows = @(Get-DeletedBam | Sort-Object Time -Descending) }
    catch { $status.Text = "    Deleted BAM failed: $($_.Exception.Message)"; return }
    $status.Text = "    Deleted BAM: $($rows.Count) recovered."
    $d = New-Dialog "Deleted BAM  ($($rows.Count))" 900 520
    $g = New-Grid
    foreach ($c in @(@('Last run', 45), @('File', 25), @('Path', 160))) {
        $n = $g.Columns.Add($c[0], $c[0]); $g.Columns[$n].FillWeight = $c[1]
    }
    foreach ($r in $rows) {
        $when = 'unknown'; if ($r.Time) { $when = $r.Time.ToString('yyyy-MM-dd HH:mm:ss') }
        $n = $g.Rows.Add([object[]]@($when, (Get-Found $r.Path), $r.Path))
        if (@(Get-ClientNames $r.Path)) { $g.Rows[$n].DefaultCellStyle.BackColor = $glow }
    }
    $note = New-Object Windows.Forms.Label -Property @{ Dock = 'Bottom'; Height = 34; BackColor = $panel; ForeColor = $grey; TextAlign = 'MiddleLeft'; Text = '   Removed from BAM, often by Windows itself. No result does not clear anyone.' }
    $d.Controls.AddRange(@($g, $note)); $g.BringToFront()
    [void]$d.ShowDialog($form); $d.Dispose()
}
function Show-Rows {
    $grid.Rows.Clear(); $grid.Columns.Clear()
    $withIcon = $script:view -ne 'Prefetch'
    foreach ($c in $columns[$script:view]) {
        $type = [string]
        if ($c -eq 'Run count') { $type = [int] }
        $col = New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = $c; HeaderText = $c; ValueType = $type; FillWeight = 100 }
        if ($c -in 'Path', 'SHA256') { $col.FillWeight = 230 }
        if ($c -in 'This boot', 'File', 'Signature', 'Run count') { $col.FillWeight = 60 }
        if ($c -eq 'Ago') { $col.SortMode = 'NotSortable' }
        [void]$grid.Columns.Add($col)
    }
    if ($withIcon) { $grid.Columns[0].DefaultCellStyle.Padding = '36,0,0,0' }
    $query = $search.Text.Trim()
    foreach ($item in $script:data[$script:view]) {
        if ($linkedOnly.Checked -and -not $item.Linked) { continue }
        if ($bootOnly.Checked -and -not $item.Boot -and $script:view -ne 'Files') { continue }
        if ($unsignedOnly.Checked -and $withIcon -and $item.Cells -notcontains 'Unsigned') { continue }
        if ($query -and ($item.Cells -join ' ').IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $row = $grid.Rows.Add([object[]]$item.Cells)
        $grid.Rows[$row].Tag = $item
        if ($item.Linked -and $item.Boot) { $grid.Rows[$row].DefaultCellStyle.BackColor = $glow }
        foreach ($cell in $grid.Rows[$row].Cells) {
            switch ([string]$cell.Value) {
                'Signed' { $cell.Style.ForeColor = $green }
                'Unsigned' { $cell.Style.ForeColor = $red }
                'Invalid' { $cell.Style.ForeColor = $red }
                'Not found' { $cell.Style.ForeColor = $amber }
            }
        }
    }
    $grid.ClearSelection()
    $history.Visible = $script:view -eq 'Prefetch'
    Show-History $null
    foreach ($key in $tabButtons.Keys) {
        $b = $tabButtons[$key]
        $b.Text = "$key  ($($script:data[$key].Count))"
        if ($key -eq $script:view) { $b.BackColor = $purple; $b.ForeColor = $white } else { $b.BackColor = $panel; $b.ForeColor = $soft }
    }
}

$form = New-Object Windows.Forms.Form -Property @{ Text = 'BedrockHunter'; ClientSize = '1180,700'; MinimumSize = '900,500'; StartPosition = 'CenterScreen'; BackColor = $bg; ForeColor = $text; Font = (New-Font 13) }

$header = New-Object Windows.Forms.Panel -Property @{ Dock = 'Top'; Height = 84; BackColor = $bg }
$title = New-Object Windows.Forms.Label -Property @{ BackColor = [Drawing.Color]::Transparent; Text = 'BedrockHunter'; Location = '24,12'; AutoSize = $true; ForeColor = $purple; Font = (New-Font 28 'Bold') }
$credit = New-Object Windows.Forms.Label -Property @{ BackColor = [Drawing.Color]::Transparent; Text = "Made by n1qlory $([char]0x2665)"; Location = '28,54'; AutoSize = $true; ForeColor = $soft; Font = (New-Object Drawing.Font 'Segoe UI', 15, ([Drawing.FontStyle]::Regular), ([Drawing.GraphicsUnit]::Pixel)) }
$scan = New-FlatButton 'SCAN' 140 $purple $white
$scan.Location = '1016,23'; $scan.Anchor = 'Top, Right'
$header.Size = '1180,84'
$header.Controls.AddRange(@($title, $credit, $scan))

$navBar = New-Object Windows.Forms.FlowLayoutPanel -Property @{ Dock = 'Top'; Height = 62; Padding = '24,12,0,0'; BackColor = $bg }
$tabButtons = [ordered]@{}
foreach ($key in 'BAM', 'Prefetch', 'Files') {
    $b = New-FlatButton $key 160 $panel $soft
    $b.Tag = $key
    $b.Add_Click({ param($s, $ev) $script:view = $s.Tag; Show-Rows })
    $tabButtons[$key] = $b
    $navBar.Controls.Add($b)
}

$filterBar = New-Object Windows.Forms.FlowLayoutPanel -Property @{ Dock = 'Top'; Height = 46; Padding = '24,8,0,0'; BackColor = $bg }
$searchLabel = New-Object Windows.Forms.Label -Property @{ Text = 'Search'; AutoSize = $true; ForeColor = $grey; Margin = '0,4,8,0' }
$search = New-Object Windows.Forms.TextBox -Property @{ Width = 320; BorderStyle = 'FixedSingle'; BackColor = $panel; ForeColor = $text }
$linkedOnly = New-Switch 'Client-linked only' $true
$bootOnly = New-Switch 'This boot only' $false
$unsignedOnly = New-Switch 'Unsigned only' $false
$filterBar.Controls.AddRange(@($searchLabel, $search, $linkedOnly, $bootOnly, $unsignedOnly))
$bootOnly.Add_CheckedChanged({ Show-Rows })
$unsignedOnly.Add_CheckedChanged({ Show-Rows })
$deletedButton = New-FlatButton 'Deleted BAM' 150 $panel $amber
$deletedButton.Margin = '60,0,10,0'
$deletedButton.Add_Click({ Show-DeletedBam })
$infoButton = New-FlatButton 'BAM info' 120 $panel $soft
$infoButton.Add_Click({ Show-BamInfo })
$navBar.Controls.AddRange(@($deletedButton, $infoButton))
$search.Add_TextChanged({ Show-Rows })
$linkedOnly.Add_CheckedChanged({ Show-Rows })

$grid = New-Grid
$grid.Add_CellPainting({ param($sender, $ev)
    if ($script:view -eq 'Prefetch' -or $ev.RowIndex -lt 0 -or $ev.ColumnIndex -ne 0) { return }
    $ev.Paint($ev.CellBounds, [Windows.Forms.DataGridViewPaintParts]::All)
    $item = $sender.Rows[$ev.RowIndex].Tag
    if ($item) { $ev.Graphics.DrawImage((Get-FileIcon $item.Path), $ev.CellBounds.X + 12, $ev.CellBounds.Y + 8, 18, 18) }
    $ev.Handled = $true
})
$status = New-Object Windows.Forms.Label -Property @{ Dock = 'Bottom'; Height = 34; BackColor = $panel; ForeColor = $soft; TextAlign = 'MiddleLeft'; Text = '    Ready. Press SCAN.' }

$scan.Add_Click({
    $scan.Enabled = $false
    $status.Text = '    Scanning... the window may freeze for a bit.'
    [Windows.Forms.Application]::DoEvents()
    $script:data = @{ BAM = @(); Prefetch = @(); Files = @() }
    $script:icons = @{}; $script:signs = @{}
    $problems = @(); $paths = @{}; $leafs = @{}; $seen = @{ Bubbly = 0; Citron = 0; Nitro = 0; Torio = 0; Horion = 0; Nyx = 0 }; $nitro = @{}; $unchecked = 0
    try {
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        $script:boot = $boot


        try {
            [Diagnostics.Process]::EnterDebugMode()
            $procs = @(Get-Process explorer -ErrorAction SilentlyContinue)
            if (-not $procs) { throw 'explorer.exe is not running' }
            $dlls = @{}
            foreach ($p in $procs) {
                foreach ($s in [JarScan]::Process($p.Id, "$pattern|\.dll")) {
                    if ($s -like "*$ownName*") { continue }
                    # remember every DLL path, so a renamed one can be checked by its contents
                    foreach ($path in Get-PathsFromText $s) {
                        if ($path -match '\.dll$' -and -not $path.StartsWith("$env:SystemRoot\", [StringComparison]::OrdinalIgnoreCase)) { $dlls[$path] = $true }
                    }
                    if ($s -notmatch $pattern) { continue }
                    $client = @(Get-ClientNames $s)
                    foreach ($c in $client) { $seen[$c]++ }
                    foreach ($path in Get-PathsFromText $s) {
                        $paths[$path] = (@($paths[$path] -split ', ') + $client | Where-Object { $_ } | Sort-Object -Unique) -join ', '
                    }
                }
            }
            foreach ($dll in $dlls.Keys) {
                try {
                    $found = Get-FileClient $dll
                    if ($found) { $paths[$dll] = "$found (path in Explorer)" }
                } catch { $unchecked++ }
            }
        } catch { $problems += "Explorer: $($_.Exception.Message)" }

        foreach ($path in $paths.Keys) {
            if ($path -match '\.exe$') {
                $leaf = Split-Path $path -Leaf
                $leafs[$leaf.Substring(0, [Math]::Min(29, $leaf.Length))] = $true   # prefetch header keeps 29 chars
            }
        }

        foreach ($dir in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
            foreach ($sub in 'Downloads', 'Desktop', 'AppData\Local\Temp') {
                Get-ChildItem -LiteralPath (Join-Path $dir.FullName $sub) -Recurse -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.Length -ge 100KB -and $_.Length -le 60MB } | ForEach-Object {
                        try {
                            $found = Get-FileClient $_.FullName
                            if ($found) {
                                $nitro[$_.FullName] = $found
                                $paths[$_.FullName] = $found
                                if ($_.Name.Length) { $leafs[$_.Name.Substring(0, [Math]::Min(29, $_.Name.Length))] = $true }
                            }
                        } catch { $unchecked++ }
                    }
            }
        }

        # a DLL can be injected without its launcher, so check what Minecraft has loaded right now
        foreach ($game in Get-Process 'Minecraft.Windows' -ErrorAction SilentlyContinue) {
            try {
                foreach ($module in $game.Modules) {
                    $file = $module.FileName
                    if (-not $file -or $file.StartsWith("$env:SystemRoot\", [StringComparison]::OrdinalIgnoreCase)) { continue }
                    try {
                        $found = Get-FileClient $file
                        if ($found) { $paths[$file] = "$found (loaded in Minecraft)" }
                    } catch { $unchecked++ }
                }
            } catch { $problems += "Minecraft modules: $($_.Exception.Message)" }
        }

        # client data folders stay on disk after a reboot, unlike Explorer memory
        foreach ($dir in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
            foreach ($folder in 'Local\Bubbly', 'Local\Citron', 'Local\CitronLite', 'Local\CitronV2', 'Roaming\CitronV2', 'Local\Citron v2', 'Roaming\Citron v2') {
                Get-ChildItem -LiteralPath (Join-Path $dir.FullName "AppData\$folder") -Recurse -File -ErrorAction SilentlyContinue |
                    Sort-Object LastWriteTime -Descending | Select-Object -First 10 |
                    ForEach-Object { $paths[$_.FullName] = @(Get-ClientNames $folder) -join ', ' }
            }
        }

        $script:data.Files = @(foreach ($path in $paths.Keys | Sort-Object) {
            $disk = Test-OnDisk $path
            $hash = ''
            if ($disk -eq 'YES') { try { $hash = (Get-FileHash -LiteralPath $path).Hash } catch { $hash = 'could not hash' } }
            [pscustomobject]@{ Linked = $true; Boot = $false; Path = $path; Cells = @((Split-Path $path -Leaf), $paths[$path], (Get-Found $path), (Get-Sign $path), $path, $hash) }
        })

        try {
            $script:data.BAM = @(foreach ($e in Get-BamEntries | Sort-Object LastRun -Descending) {
                $content = $nitro[$e.Path]
                if (-not $content) { try { $content = Get-FileClient $e.Path } catch { $unchecked++ } }
                if ($content) {
                    $leaf = Split-Path $e.Path -Leaf
                    $leafs[$leaf.Substring(0, [Math]::Min(29, $leaf.Length))] = $true
                }
                # ran from a user folder and is no longer there: a lead, not a client match
                $deleted = $e.Path -match '^[a-z]:\\Users\\.+\.exe$' -and -not (Test-Path -LiteralPath $e.Path)
                if ($deleted -and $e.LastRun -ge $boot) {
                    $leaf = Split-Path $e.Path -Leaf
                    $leafs[$leaf.Substring(0, [Math]::Min(29, $leaf.Length))] = $true
                }
                $linked = $content -or ($deleted -and $e.LastRun -ge $boot) -or $e.Path -match $pattern -or $paths.ContainsKey($e.Path)
                $isBoot = $e.LastRun -ge $boot
                $mark = 'no'; if ($isBoot) { $mark = 'YES' }
                $client = @(@($paths[$e.Path] -split ', ') + @(Get-ClientNames $e.Path) + @($content) + @(if ($deleted) { 'deleted/moved' }) | Where-Object { $_ } | Sort-Object -Unique) -join ', '
                [pscustomobject]@{ Linked = $linked; Boot = $isBoot; Cells = @((Split-Path $e.Path -Leaf), $client, $e.LastRun.ToString('yyyy-MM-dd HH:mm:ss'), $mark, (Get-Found $e.Path), (Get-Sign $e.Path), $e.Path); Path = $e.Path }
            })
        } catch { $problems += "BAM: $($_.Exception.Message)" }

        try {
            # DPS can keep "!!name!build time!" after the file is deleted (until a reboot or service restart)
            $dps = Get-CimInstance Win32_Service -Filter "Name='DPS'"
            if ($dps.State -ne 'Running') { throw 'service is not running (check why)' }
            $builds = @{
                '2017/03/21:05:08:20' = 'Nitro'
                '2026/09/25:17:34:37' = 'Bubbly'
                '2026/10/23:00:36:41' = 'Bubbly Clicker'
                '2026/12/14:14:57:15' = 'Citron Clicker'
                '2026/12/14:15:40:04' = 'Citron Spoofer'
                '2026/12/24:20:03:36' = 'Citron'
                '2026/12/27:00:17:50' = 'Paid Citron'
                '2026/12/24:14:06:14' = 'Torio'
                '2050/11/10:11:43:35' = 'Horion'
                '2026/12/10:23:48:36' = 'Nyx Launcher'
            }
            $times = $builds.Keys -join '|'
            $found = @([JarScan]::Process([int]$dps.ProcessId, $times))
            $script:data.BAM = @(foreach ($s in $found) {
                if ($s -match "!([^!]+)!($times)") {
                    $name = $Matches[1]
                    $which = $builds[$Matches[2]]
                    $leafs[$name.Substring(0, [Math]::Min(29, $name.Length))] = $true
                    [pscustomobject]@{ Linked = $true; Boot = $false; Path = $name; Cells = @($name, "$which (DPS record)", 'no time in DPS', '?', 'Unknown', '-', 'from DPS memory') }
                }
            }) + @($script:data.BAM)
        } catch { $problems += "DPS: $($_.Exception.Message)" }

        try {
            $pfs = @(Get-ChildItem "$env:SystemRoot\Prefetch\*.pf")
            if (-not $pfs) { throw 'no .pf files (Prefetch disabled or cleared?)' }
            $bad = 0
            $rows = foreach ($pf in $pfs) {
                try {
                    $raw = [JarScan]::Prefetch([IO.File]::ReadAllBytes($pf.FullName))
                    $info = Read-PrefetchInfo $raw
                    if (-not $info.Runs) { continue }
                    $link = ''
                    if ($info.Name -match $pattern -or $leafs.ContainsKey($info.Name)) { $link = 'program' }
                    else {
                        # a renamed client still opens its own AppData folder, and Prefetch records that
                        $refs = @([JarScan]::Buffer($raw, $pattern) | Where-Object { $_ -notlike "*$ownName*" })
                        $used = @($refs | ForEach-Object { if ($_ -match '\\APPDATA\\(LOCAL|ROAMING)\\(BUBBLY|CITRON(LITE|V2| V2)?)\\') { @(Get-ClientNames $Matches[2]) } } | Sort-Object -Unique)
                        if ($used) { $link = "used $($used -join ', ') folder" }
                        elseif ($refs) { $link = 'mentions term' }
                    }
                    $last = $info.Runs[0]
                    $mark = 'no'; if ($last -ge $boot) { $mark = 'YES' }
                    [pscustomobject]@{ Linked = [bool]$link; Boot = $last -ge $boot; Last = $last; Runs = @($info.Runs); Cells = @($info.Name, $last.ToString('yyyy-MM-dd HH:mm:ss'), (Get-Ago $last), $mark, $info.Count, $link, $pf.Name) }
                } catch { $bad++ }
            }
            $script:data.Prefetch = @($rows | Sort-Object Last -Descending)
            if ($bad) { $problems += "$bad prefetch file(s) unreadable" }
        } catch { $problems += "Prefetch: $($_.Exception.Message)" }

        $status.Text = "    Scan done. Boot time $($boot.ToString('yyyy-MM-dd HH:mm:ss')). Highlighted = linked and run since boot."
        if ($unchecked) { $problems += "$unchecked file(s) not checked by content" }
        $status.Text += "  Explorer matches: Bubbly $($seen.Bubbly), Citron $($seen.Citron), Nitro $($seen.Nitro), Torio $($seen.Torio), Horion $($seen.Horion), Nyx $($seen.Nyx)."
        if ($problems) { $status.Text = "    INCOMPLETE: $($problems -join '; ')  |  Bubbly $($seen.Bubbly), Citron $($seen.Citron), Nitro $($seen.Nitro), Torio $($seen.Torio), Horion $($seen.Horion), Nyx $($seen.Nyx)" }
    } catch {
        $status.Text = "    SCAN FAILED: $($_.Exception.Message)"
    } finally {
        Show-Rows
        $scan.Enabled = $true
    }
})

$gridHost = New-Object Windows.Forms.Panel -Property @{ Dock = 'Fill'; Padding = '24,8,24,12'; BackColor = $bg }
$history = New-Object Windows.Forms.Panel -Property @{ Dock = 'Bottom'; Height = 210; Padding = '0,10,0,0'; Visible = $false }
$historyTitle = New-Object Windows.Forms.Label -Property @{ Dock = 'Top'; Height = 30; BackColor = $panel; ForeColor = $soft; Font = (New-Font 13 'Bold'); TextAlign = 'MiddleLeft' }
$runList = New-Object Windows.Forms.ListView -Property @{ Dock = 'Fill'; View = 'Details'; FullRowSelect = $true; BorderStyle = 'FixedSingle'; BackColor = $bg; ForeColor = $text; HeaderStyle = 'Nonclickable' }
foreach ($c in @(@('#', 45), @('Date', 260), @('Time', 110), @('Ago', 170), @('This boot', 90))) { [void]$runList.Columns.Add($c[0], $c[1]) }
$history.Controls.AddRange(@($runList, $historyTitle))
$grid.Add_SelectionChanged({ if ($grid.SelectedRows.Count) { Show-History $grid.SelectedRows[0].Tag } })
$gridHost.Controls.AddRange(@($grid, $history))
$form.Controls.AddRange(@($gridHost, $status, $filterBar, $navBar, $header))
$form.Icon = New-AppIcon
$form.Add_Shown({ Set-DarkTitle $form })
Show-Fade $form
Show-Rows
[void]$form.ShowDialog()
$form.Dispose()
