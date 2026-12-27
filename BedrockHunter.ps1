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
function New-Font($px, $style = 'Regular') { New-Object Drawing.Font 'Segoe UI', $px, ([Drawing.FontStyle]$style), ([Drawing.GraphicsUnit]::Pixel) }
$white = [Drawing.Color]::White
$deep = New-Color 59 24 120; $purple = New-Color 124 58 237; $lilac = New-Color 237 231 255
$pale = New-Color 249 247 255; $ink = New-Color 40 30 62; $grey = New-Color 122 112 145

$script:data = @{ BAM = @(); Prefetch = @(); Files = @() }
$script:view = 'BAM'
# no file path when run from a link: fall back to the tool name
$ownName = if ($PSCommandPath) { [IO.Path]::GetFileNameWithoutExtension($PSCommandPath) } else { 'BedrockHunter' }
$columns = @{
    BAM      = 'Program', 'Client', 'Last run', 'This boot', 'On disk', 'Path'
    Prefetch = 'Program', 'Last run', 'Ago', 'This boot', 'Run count', 'Link', 'Prefetch file'
    Files    = 'File', 'Client', 'On disk', 'Path', 'SHA256'
}

function New-FlatButton($label, $w, $back, $fore) {
    $b = New-Object Windows.Forms.Button -Property @{ Text = $label; Size = "$w,38"; FlatStyle = 'Flat'; BackColor = $back; ForeColor = $fore; Font = (New-Font 14 'Bold'); Cursor = 'Hand'; Margin = '0,0,10,0' }
    $b.FlatAppearance.BorderSize = 0
    $shape = New-Object Drawing.Drawing2D.GraphicsPath
    $shape.AddArc(0, 0, 18, 18, 180, 90); $shape.AddArc($w - 19, 0, 18, 18, 270, 90)
    $shape.AddArc($w - 19, 19, 18, 18, 0, 90); $shape.AddArc(0, 19, 18, 18, 90, 90)
    $shape.CloseFigure()
    $b.Region = New-Object Drawing.Region $shape
    $b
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
        if ($run -ge $script:boot) { $mark = 'YES'; $entry.BackColor = $lilac }
        [void]$entry.SubItems.AddRange([string[]]@($run.ToString('dddd, dd MMM yyyy'), $run.ToString('HH:mm:ss'), (Get-Ago $run), $mark))
        [void]$runList.Items.Add($entry)
    }
}
function Show-Rows {
    $grid.Rows.Clear(); $grid.Columns.Clear()
    foreach ($c in $columns[$script:view]) {
        $type = [string]
        if ($c -eq 'Run count') { $type = [int] }
        $col = New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = $c; HeaderText = $c; ValueType = $type; FillWeight = 100 }
        if ($c -in 'Path', 'SHA256') { $col.FillWeight = 230 }
        if ($c -in 'This boot', 'On disk', 'Run count') { $col.FillWeight = 55 }
        if ($c -eq 'Ago') { $col.SortMode = 'NotSortable' }
        [void]$grid.Columns.Add($col)
    }
    $query = $search.Text.Trim()
    foreach ($item in $script:data[$script:view]) {
        if ($linkedOnly.Checked -and -not $item.Linked) { continue }
        if ($query -and ($item.Cells -join ' ').IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $row = $grid.Rows.Add([object[]]$item.Cells)
        $grid.Rows[$row].Tag = $item
        if ($item.Linked -and $item.Boot) {
            $grid.Rows[$row].DefaultCellStyle.BackColor = $lilac
            $grid.Rows[$row].DefaultCellStyle.ForeColor = $deep
            $grid.Rows[$row].DefaultCellStyle.Font = New-Font 13 'Bold'
        }
    }
    $grid.ClearSelection()
    $history.Visible = $script:view -eq 'Prefetch'
    Show-History $null
    foreach ($key in $tabButtons.Keys) {
        $b = $tabButtons[$key]
        $b.Text = "$key  ($($script:data[$key].Count))"
        if ($key -eq $script:view) { $b.BackColor = $purple; $b.ForeColor = $white } else { $b.BackColor = $lilac; $b.ForeColor = $deep }
    }
}

$form = New-Object Windows.Forms.Form -Property @{ Text = 'BedrockHunter'; ClientSize = '1180,700'; MinimumSize = '900,500'; StartPosition = 'CenterScreen'; BackColor = $white; ForeColor = $ink; Font = (New-Font 13) }

$header = New-Object Windows.Forms.Panel -Property @{ Dock = 'Top'; Height = 84; BackColor = $deep }
$header.Add_Paint({
    param($s, $ev)
    if ($s.Width -lt 1) { return }
    $gradient = New-Object Drawing.Drawing2D.LinearGradientBrush $s.ClientRectangle, $deep, $purple, ([Drawing.Drawing2D.LinearGradientMode]::Horizontal)
    $ev.Graphics.FillRectangle($gradient, $s.ClientRectangle)
    $gradient.Dispose()
})
$header.Add_Resize({ param($s, $ev) $s.Invalidate() })
$title = New-Object Windows.Forms.Label -Property @{ BackColor = [Drawing.Color]::Transparent; Text = 'BedrockHunter'; Location = '24,12'; AutoSize = $true; ForeColor = $white; Font = (New-Font 28 'Bold') }
$credit = New-Object Windows.Forms.Label -Property @{ BackColor = [Drawing.Color]::Transparent; Text = "Made by n1qlory $([char]0x2665)"; Location = '28,52'; AutoSize = $true; ForeColor = $lilac }
$scan = New-FlatButton 'SCAN' 140 $white $deep
$scan.Location = '1016,23'; $scan.Anchor = 'Top, Right'
$header.Size = '1180,84'
$header.Controls.AddRange(@($title, $credit, $scan))

$navBar = New-Object Windows.Forms.FlowLayoutPanel -Property @{ Dock = 'Top'; Height = 62; Padding = '24,12,0,0'; BackColor = $white }
$tabButtons = [ordered]@{}
foreach ($key in 'BAM', 'Prefetch', 'Files') {
    $b = New-FlatButton $key 160 $lilac $deep
    $b.Tag = $key
    $b.Add_Click({ param($s, $ev) $script:view = $s.Tag; Show-Rows })
    $tabButtons[$key] = $b
    $navBar.Controls.Add($b)
}

$filterBar = New-Object Windows.Forms.FlowLayoutPanel -Property @{ Dock = 'Top'; Height = 46; Padding = '24,8,0,0'; BackColor = $white }
$searchLabel = New-Object Windows.Forms.Label -Property @{ Text = 'Search'; AutoSize = $true; ForeColor = $grey; Margin = '0,4,8,0' }
$search = New-Object Windows.Forms.TextBox -Property @{ Width = 320; BorderStyle = 'FixedSingle'; BackColor = $pale; ForeColor = $ink }
$linkedOnly = New-Object Windows.Forms.CheckBox -Property @{ Text = 'Client-linked only'; AutoSize = $true; Checked = $true; ForeColor = $deep; Margin = '20,3,0,0' }
$filterBar.Controls.AddRange(@($searchLabel, $search, $linkedOnly))
$search.Add_TextChanged({ Show-Rows })
$linkedOnly.Add_CheckedChanged({ Show-Rows })

$grid = New-Object Windows.Forms.DataGridView -Property @{ Dock = 'Fill'; ReadOnly = $true; AllowUserToAddRows = $false; AllowUserToResizeRows = $false; RowHeadersVisible = $false; AutoSizeColumnsMode = 'Fill'; SelectionMode = 'FullRowSelect'; BackgroundColor = $white; BorderStyle = 'None'; CellBorderStyle = 'SingleHorizontal'; ColumnHeadersBorderStyle = 'None'; GridColor = $lilac; EnableHeadersVisualStyles = $false; ColumnHeadersHeightSizeMode = 'DisableResizing'; ColumnHeadersHeight = 36; ClipboardCopyMode = 'EnableAlwaysIncludeHeaderText' }
$grid.RowTemplate.Height = 36
$grid.DefaultCellStyle.Padding = '8,0,8,0'
$grid.ColumnHeadersDefaultCellStyle.Padding = '8,0,8,0'
$grid.DefaultCellStyle.BackColor = $white
$grid.DefaultCellStyle.SelectionBackColor = $purple
$grid.DefaultCellStyle.SelectionForeColor = $white
$grid.AlternatingRowsDefaultCellStyle.BackColor = $pale
$grid.ColumnHeadersDefaultCellStyle.BackColor = $purple
$grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = $purple
$grid.ColumnHeadersDefaultCellStyle.ForeColor = $white
$grid.ColumnHeadersDefaultCellStyle.Font = New-Font 13 'Bold'

$status = New-Object Windows.Forms.Label -Property @{ Dock = 'Bottom'; Height = 34; BackColor = $lilac; ForeColor = $deep; TextAlign = 'MiddleLeft'; Text = '    Ready. Press SCAN.' }

$scan.Add_Click({
    $scan.Enabled = $false
    $status.Text = '    Scanning... the window may freeze for a bit.'
    [Windows.Forms.Application]::DoEvents()
    $script:data = @{ BAM = @(); Prefetch = @(); Files = @() }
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
            [pscustomobject]@{ Linked = $true; Boot = $false; Cells = @((Split-Path $path -Leaf), $paths[$path], $disk, $path, $hash) }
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
                [pscustomobject]@{ Linked = $linked; Boot = $isBoot; Cells = @((Split-Path $e.Path -Leaf), $client, $e.LastRun.ToString('yyyy-MM-dd HH:mm:ss'), $mark, (Test-OnDisk $e.Path), $e.Path) }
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
                    [pscustomobject]@{ Linked = $true; Boot = $false; Cells = @($name, "$which (DPS record)", 'no time in DPS', '?', 'unknown', 'from DPS memory') }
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

$gridHost = New-Object Windows.Forms.Panel -Property @{ Dock = 'Fill'; Padding = '24,8,24,12'; BackColor = $white }
$history = New-Object Windows.Forms.Panel -Property @{ Dock = 'Bottom'; Height = 210; Padding = '0,10,0,0'; Visible = $false }
$historyTitle = New-Object Windows.Forms.Label -Property @{ Dock = 'Top'; Height = 30; BackColor = $purple; ForeColor = $white; Font = (New-Font 13 'Bold'); TextAlign = 'MiddleLeft' }
$runList = New-Object Windows.Forms.ListView -Property @{ Dock = 'Fill'; View = 'Details'; FullRowSelect = $true; BorderStyle = 'FixedSingle'; BackColor = $white; ForeColor = $ink; HeaderStyle = 'Nonclickable' }
foreach ($c in @(@('#', 45), @('Date', 260), @('Time', 110), @('Ago', 170), @('This boot', 90))) { [void]$runList.Columns.Add($c[0], $c[1]) }
$history.Controls.AddRange(@($runList, $historyTitle))
$grid.Add_SelectionChanged({ if ($grid.SelectedRows.Count) { Show-History $grid.SelectedRows[0].Tag } })
$gridHost.Controls.AddRange(@($grid, $history))
$form.Controls.AddRange(@($gridHost, $status, $filterBar, $navBar, $header))
$form.Icon = New-AppIcon
$form.Add_Shown({
    # Windows 11 title bar colours (0x00BBGGRR); older Windows ignores these
    $caption = 0x78183B; $captionText = 0xFFFFFF
    [void][N1.Dwm]::DwmSetWindowAttribute($form.Handle, 35, [ref]$caption, 4)
    [void][N1.Dwm]::DwmSetWindowAttribute($form.Handle, 36, [ref]$captionText, 4)
})
Show-Rows
[void]$form.ShowDialog()
$form.Dispose()
