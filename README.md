<p align="center"><img src="assets/logo.png" width="140" alt="Antivirus Gutiti"></p>

<h1 align="center">Antivirus Gutiti · Hunter Engine</h1>
<p align="center"><b>Hecho por LM LaborSoft SpA</b><br>Investiga, encuentra, entiende y neutraliza amenazas en Windows.<br><i>Agresivo contra el malware, extremadamente cuidadoso con Windows.</i></p>

![Captura](assets/captura.png)

## Descargar y usar

1. Ve a **Releases** y descarga `AntivirusGutiti.zip`.
2. Descomprime la carpeta completa (el `.exe` necesita la carpeta `definitions` a su lado).
3. Abre `AntivirusGutiti.exe` → acepta el permiso de administrador.
4. Pulsa **INICIAR CACERÍA**, revisa los hallazgos y neutraliza lo marcado.

Requisitos: Windows 10/11 (64 bits). No hay que instalar nada: usa .NET Framework 4.8, que ya viene con Windows.

> Si Windows SmartScreen muestra "Windows protegió su PC", pulsa **Más información → Ejecutar de todas formas**. Pasa con cualquier programa nuevo sin firma digital de pago. Compara el SHA256 del `.exe` con el de `SHA256.txt` en el release.

## Módulos

| Módulo | Qué hace |
|---|---|
| **GUTITI HUNTER** | Cacería por comportamiento en 22 módulos: claves de inicio, Active Setup, tareas programadas, servicios, **drivers del kernel** (firma, ubicación, modo testsigning), procesos (suplantación de nombres de Windows, árbol padre-hijo, procesos invisibles), **DLL sideloading**, criptomineros por CPU, conexiones de red y puertos de RAT, persistencia WMI, IFEO/Winlogon/AppInit/AppCertDlls/LSA/COM hijacking, protecciones apagadas, hosts/proxy/DNS, políticas forzadas y extensiones de navegador, notificaciones push, accesos directos secuestrados, adware conocido, ejecutables ocultos en AppData/Temp/ProgramData, origen de las descargas (Mark of the Web), ransomware, USB y particiones. Al final **correlaciona**: si un mismo archivo aparece en varios mecanismos, lo marca como cadena de persistencia. Cada hallazgo indica su técnica **MITRE ATT&CK**. |
| **THREAT INTELLIGENCE** | Historial de Microsoft Defender con detección de amenazas **reincidentes** (las que vuelven después de borrarse), exclusiones que ocultan malware y el origen de las descargas. |
| **DEEP SCAN** | Motor de firmas Microsoft Defender: rápido, total extremo (todos los discos + USB), carpeta o pendrive, y **Defender Offline** (escaneo antes de que arranque Windows, para rootkits). Actualiza las firmas antes de cada escaneo. |
| **FORENSIC ANALYSIS** | Laboratorio **estático** (no ejecuta la muestra): MD5/SHA1/SHA256, firma Authenticode y catálogo, tipo real vs extensión, estructura PE, entropía por sección, empaquetadores, overlay, APIs peligrosas, IOC (URLs, IPs, billeteras cripto, webhooks de Discord, bots de Telegram), decodificación de Base64 en scripts, reglas **YARA** opcionales y veredicto de Defender. Puede abrir la muestra en **Windows Sandbox** sin red, o buscar su hash en VirusTotal (solo el hash). |
| **SYSTEM INTEGRITY** | Estado real de Defender, Firewall, UAC, Secure Boot, bloqueo de drivers vulnerables, HVCI, testsigning, Windows Update y SmartScreen. Reparación con **SFC** y **DISM**. "Reforzar defensas" solo enciende protecciones, nunca las apaga. |
| **THREAT NEUTRALIZATION** | Antes de tocar nada crea un **punto de restauración**. Detiene procesos, elimina persistencias, deshabilita servicios y drivers, y mueve los archivos a `C:\GutitiCuarentena` (renombrados a `.gutiti`, no se pueden ejecutar). Guarda respaldo `.reg` de las claves y `.xml` de las tareas. Después **re-verifica** que no queden rastros activos. Todo se puede **restaurar** desde la interfaz. |
| **LIVE MONITORING** | Mientras Gutiti está abierto, avisa en tiempo real (con notificación de Windows) si aparecen procesos sospechosos, servicios, drivers, tareas o entradas de inicio nuevas, exclusiones de Defender o suscripciones WMI; si se apaga Defender o el Firewall; o si un archivo neutralizado **reaparece**. |
| **SECURITY REPORT** | Informe HTML en el escritorio con todos los hallazgos, la evidencia, las acciones y el registro técnico. |

### Investigación en 10 pasos
Doble clic en un hallazgo: 1) identificación → 2) datos técnicos (hash, firma, versión, nombre original) → 3) proceso que lo usa y su cadena de padres, conexiones y procesos hijos → 4) archivos y hallazgos relacionados → 5) cómo llegó (URL de descarga, descargas en los minutos anteriores, programas instalados ese día) → 6) persistencia → 7) riesgo → 8) acción propuesta → 9) ejecución autorizada → 10) re-verificación.

## Reglas de seguridad del motor
- Nunca toca archivos dentro de `C:\Windows` (excepto Temp), apps de la Store, Windows Defender ni nada firmado por Microsoft.
- Nunca termina procesos críticos (csrss, lsass, winlogon, services…) ni la sesión de AnyDesk en curso.
- Por defecto solo se marcan los hallazgos ALTO o CRÍTICO que tienen una acción automática y segura. Los procesos de consola, extensiones y DNS los revisa una persona.
- Nada se ejecuta sin confirmación. Los archivos bloqueados se eliminan en el siguiente arranque, antes de que carguen.
- No inventa amenazas ni muestra porcentajes falsos: el progreso son pasos reales y el veredicto del laboratorio es la suma de evidencias enumeradas.

## Arquitectura
```
src/Core/Hunter.cs        Motor de caza (22 módulos + correlación)
src/Core/Util.cs          Firmas Authenticode/catálogo, evaluación de comandos, registro, forense
src/Core/Defender.cs      Motor Microsoft Defender (WMI + MpCmdRun) y tabla TCP por proceso
src/Core/Lab.cs           Laboratorio forense estático + Windows Sandbox + YARA
src/Core/Investigator.cs  Investigación en 10 pasos y verificación
src/Core/Neutralizer.cs   Cuarentena reversible, neutralización y reglas de seguridad
src/Core/Monitor.cs       Monitoreo en vivo e integridad del sistema
src/Core/Report.cs        Informe HTML
src/UI/*                  Interfaz (WinForms dibujada a mano)
definitions/              Definiciones del Hunter Engine (actualizables sin recompilar)
```

### YARA (opcional)
Coloca `yara64.exe` (de https://github.com/VirusTotal/yara/releases) en `tools\` junto al `.exe` y tus reglas `.yar` en `rules\`. El laboratorio las aplica automáticamente.

## Compilar
```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```
Usa el compilador de C# que trae Windows; no necesita Visual Studio. El resultado queda en `dist\`.

## Falsos positivos
Un antivirus casero sin firma de código puede ser marcado por Defender como `Wacatac.H!ml` (detección genérica por aprendizaje automático). Si pasa, envía el `.exe` a Microsoft como falso positivo en https://www.microsoft.com/wdsi/filesubmission. Para eliminarlo del todo hace falta un certificado de firma de código.

---
© 2026 **LM LaborSoft SpA** · Licencia MIT
