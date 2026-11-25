# Compila Antivirus Gutiti con el compilador de C# incluido en Windows (.NET Framework 4.x).
# No necesita Visual Studio ni instalar nada.  Uso:  powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path $csc)) { throw 'No se encontró csc.exe (.NET Framework 4).' }

New-Item -ItemType Directory -Force -Path (Join-Path $root 'dist'), (Join-Path $root 'obj'), (Join-Path $root 'assets') | Out-Null

$common = @('/nologo', '/optimize+', '/r:System.dll', '/r:System.Core.dll', '/r:System.Drawing.dll', '/r:System.Windows.Forms.dll', '/r:System.Management.dll', '/r:System.Web.Extensions.dll', '/r:System.Xml.dll', '/r:Microsoft.CSharp.dll')

Write-Host '1/2  Generando logo e icono…' -ForegroundColor Cyan
& $csc @common /target:exe /out:obj\IconGen.exe tools\IconGen.cs src\Logo.cs src\Theme.cs src\Models.cs
if ($LASTEXITCODE -ne 0) { throw 'Falló la compilación de IconGen' }
& .\obj\IconGen.exe assets
if ($LASTEXITCODE -ne 0) { throw 'Falló la generación del icono' }

Write-Host '2/2  Compilando AntivirusGutiti.exe…' -ForegroundColor Cyan
$src = Get-ChildItem -Recurse -Path src -Filter *.cs | ForEach-Object { $_.FullName }
& $csc @common /target:winexe /platform:anycpu /win32icon:assets\gutiti.ico /win32manifest:app.manifest /out:dist\AntivirusGutiti.exe $src
if ($LASTEXITCODE -ne 0) { throw 'Falló la compilación de Gutiti' }

Copy-Item -Recurse -Force definitions dist\
$exe = Get-Item dist\AntivirusGutiti.exe
$hash = (Get-FileHash $exe.FullName -Algorithm SHA256).Hash
"$hash  AntivirusGutiti.exe" | Set-Content -Encoding ascii dist\SHA256.txt
Write-Host ("OK  {0}  ({1:N0} KB)" -f $exe.FullName, ($exe.Length / 1KB)) -ForegroundColor Green
Write-Host "SHA256 $hash"
