# Kit de pruebas en la VM

Sirve para probar el ABA de Go y el de Rust en una máquina virtual desechable, con los
mismos escenarios, y comparar lo que hace cada uno.

**Nunca ejecutes los simuladores ni `run-round.ps1` en tu PC.** El ABA Go que tienes instalado
congela y corta lo que toca sus cebos. Además, `run-round.ps1` instala ABA, aísla la red un
momento y desinstala. Solo funciona dentro de una VM de Hyper-V: fuera de ella se niega a
arrancar. `compare.ps1` solo lee archivos JSON y puedes usarlo en el PC.

## Qué hay

| Archivo | Para qué |
|---|---|
| `sims\` | Simuladores inofensivos en Rust. Es un proyecto Cargo propio, fuera del crate principal |
| `run-round.ps1` | Ejecuta, dentro de la VM, una ronda con el ABA de Go o con el de Rust |
| `compare.ps1` | Compara la ronda de Go con la de Rust y te dice si se comportan igual |

### Los simuladores

No contienen malware ni direcciones o tokens de ladrones. No envían nada a ningún sitio.

| Simulador | Qué hace |
|---|---|
| `stealer.exe` | Lee los primeros 512 bytes de los cebos que le pasan y no guarda nada. Luego intenta abrir una conexión TCP a 1.1.1.1:443 cada 200 ms, sin enviar ni un byte, y espera a que ABA lo congele. Guarda el código de error de cada intento. En la VM no hay internet, así que la conexión falla con o sin ABA. El código queda anotado (10013 sería un bloqueo de WFP, pero sin ruta lo normal es 10051 antes de llegar a WFP). Para saber si ABA lo bloqueó, el kit mira los filtros WFP y `state.json`, no la conexión. |
| `flash.exe` | Abre un cebo, lee 16 bytes y termina en menos de 50 ms. Con la congelación instantánea activada, ABA lo para dentro de la propia apertura y no llega a terminar. |
| `ransomware.exe` | En una carpeta que crea él mismo, crea sus propios archivos de ejemplo. Luego los sobrescribe con XOR y los renombra a `.locked`. No toca ningún otro archivo. Si la carpeta ya existe, se niega a empezar. |

En los escenarios "confianza" y "protegido" no hace falta simulador: se usan programas de
Windows, como en el `e2e.ps1` de Go.

## Escenarios de cada ronda

`run-round.ps1` adapta las comprobaciones de `aba-go\scripts\e2e.ps1` que se pueden hacer sin
internet.

| Escenario | Qué hace | Qué comprueba |
|---|---|---|
| `install` | `aba install --yes --preset balanced --learning 0` | El servicio arranca, hay 10 cebos o más, la auditoría de archivos está activada, las trampas están apagadas, `doctor` termina bien y no hay filtros WFP |
| `non-admin-access` | Un programa sin permisos de administrador intenta leer los archivos de ABA | No puede leer `state.json`, `config.json` ni `service.log`. Sí puede leer `public\status.json`, que no dice nada comprometedor. No puede enviar comandos al servicio |
| `idle` | 2 minutos de espera y luego 10 minutos de mediciones de `famsvc.exe` | RAM (memoria en uso y privada), handles y CPU. Solo se mide |
| `builtin-test` | `aba test` | Termina bien |
| `stealer` | El ladrón, como usuario normal, lee el cebo del escritorio | Salta una alerta crítica. El proceso queda congelado de verdad y con la red cortada. Hay un filtro WFP. La congelación es instantánea. No se congela a ningún inocente. `aba report` sirve la página una sola vez, con `no-store` y sin cargar nada de fuera. `aba kill` lo termina |
| `stealer-admin` | El mismo ladrón, como administrador | Se le congela al instante igualmente |
| `autopsy-real-key` | El ladrón lee primero una clave SSH falsa (`~\.ssh\id_vm_real`, creada antes de instalar) y luego el cebo | La autopsia termina y dice que leyó datos reales, que la clave está entre lo leído y que no salió nada del PC. Guarda las pruebas. `aba autopsy` y `aba export-ioc` funcionan, y el IOC no contiene nada tuyo |
| `autopsy-bait-only` | El ladrón solo lee el cebo | La autopsia no dice que leyera nada real, y las claves SSH se vigilaron todo el rato |
| `flash` | Con la congelación instantánea activada, abre el cebo | Hay alerta. Se anota si quedó congelado dentro de la apertura o si llegó a terminar |
| `flash-instant-off` | `aba instant off`, y abre el cebo y muere en menos de 50 ms | Hay alerta aunque el proceso ya no exista (llega por el registro de eventos). Al final se vuelve a `aba instant on` |
| `ransomware` | Crea sus archivos. `aba bait add` convierte uno en cebo y luego el simulador empieza a cifrar | Alerta crítica de tipo `write` y congelación. El cebo y los archivos que van detrás quedan intactos |
| `trusted` | Una copia de `curl.exe`, firmada por Microsoft, lee el cebo | No se le congela y obtiene el archivo. Además mide cuánto tiempo lo pausó ABA |
| `resume-ignore` | Falso positivo: `aba resume <id> --ignore` | Se reanuda y se crea la regla. El mismo programa ya no alerta. Si se cambia el archivo, vuelve a saltar |
| `trust` | Se reinstala con 3 días de aprendizaje, salta el ladrón y se ejecuta `aba trust <id>` | En modo aprendizaje se le congela igual. `trust` lo descongela y crea la regla, y el programa ya no alerta. Con otro cebo vuelve a congelarse. Después se vuelve a aprendizaje 0 |
| `program-files-warn` | El ladrón, copiado en `Program Files\AbaVM`, lee un cebo | Solo es un aviso (`warn`) y no se le congela |
| `protected-impostor` | El ladrón, renombrado a `svchost.exe` y en Temp | Se le congela: un nombre de sistema no protege a un programa |
| `protected-real` | BITS (dentro del `svchost.exe` real de System32) copia el cebo | No se congela ni se mata ningún proceso de System32 y el servicio sigue en marcha. **Sin verificar hasta la primera ronda**: puede que BITS no acepte una ruta local. Si es así, lo verás en `log.txt` |
| `sweep-find` | `find.exe` lee cebos de 3 aplicaciones seguidas | Salta una alerta crítica por barrido y le corta la red |
| `release` | `aba release` | No queda nada congelado ni bloqueado, ni ningún filtro WFP |
| `strict-isolation` | Se reinstala en modo `strict` y se lanza el ladrón | La VM queda aislada (filtros `isolate` y `state.isolation`). Tras `aba release` la red vuelve y no queda ningún filtro |
| `bait-repair` | El script borra el cebo del escritorio | Salta una alerta de borrado y `aba doctor --fix` vuelve a crear el cebo |
| `read-only-commands` | `bait show`, `bait list`, `alerts`, `status --once`, `doctor`, `reports` | Todos terminan bien y `bait show` no hace saltar el cebo |
| `uninstall` | `aba uninstall --yes --purge` | Se van el servicio, los cebos, los datos, los filtros WFP y la regla de auditoría de `.ssh`. La política de auditoría y el PATH quedan como estaban, y la clave falsa sigue intacta |

Si un escenario falla a medias, queda marcado como `aborted` en `summary.json`. Entonces se
ejecuta `aba release` y la ronda sigue con el siguiente.

Pasos de `e2e.ps1` que **no** se hacen. Están en `meta.json` → `skipped`:

- Avisos al móvil (ntfy), `aba update` y la autopsia de un ladrón que envía datos por HTTP:
  necesitan internet.
- Trampa de portapapeles y de mineros: necesitan un portapapeles de escritorio o DNS hacia
  internet.
- Pasos con navegador y modos de evasión: necesitan el `ghost` de Go, que inyecta código o
  abre archivos con llamadas NT directas.
- Un programa que borra un cebo (wiper) y el marcador de app falsa. El borrado lo hace el
  propio script en `bait-repair`.

Para medir la latencia se usan tres datos de cada alerta:

- `latencyMs` y `deliveryMs`: los mide el propio ABA.
- `baitToActionMs`: el tiempo entre el acceso al cebo y la primera respuesta.
- `simReadToActionMs`: el tiempo entre la lectura que anota el simulador y la congelación.

## 1. Preparar los archivos en el PC

Esto solo compila y copia. No ejecuta nada de ABA ni ningún simulador.

> El `aba.exe` de Rust todavía no tiene CLI (en `PORT-STATUS.md`, `cli` aparece como
> pendiente). La ronda de Rust solo sirve cuando esté portada. Mientras tanto, puedes hacer
> la ronda de Go para tener la referencia.

En una PowerShell normal (sin administrador). Necesitas Go para compilar el ABA de Go:

```powershell
$repo = 'C:\Users\ikerm\Desktop\Aplicaciones\A better Antivirus'
$drop = 'C:\abavm-drop'
New-Item -ItemType Directory -Force "$drop\go", "$drop\rust", "$drop\sims", "$drop\kit" | Out-Null

# Simuladores (solo se compilan; no los ejecutes aquí)
Set-Location "$repo\aba-rust\vm\sims"
cargo build --release
Copy-Item target\release\stealer.exe, target\release\flash.exe, target\release\ransomware.exe "$drop\sims"

# Scripts del kit
Copy-Item "$repo\aba-rust\vm\run-round.ps1", "$repo\aba-rust\vm\compare.ps1" "$drop\kit"

# ABA de Go (commit b2bbf14), con las mismas opciones que .goreleaser.yaml
Set-Location "$repo\aba-go"
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags "-s -w -X main.version=b2bbf14" -o "$drop\go\aba.exe" .\cmd\aba
Copy-Item internal\minertrap\miner-pools.txt "$drop\go"

# ABA de Rust
Set-Location "$repo\aba-rust"
cargo build --release
Copy-Item target\release\aba.exe "$drop\rust"
Copy-Item src\minertrap\miner-pools.txt "$drop\rust"
```

Si este kit aún está en la rama `port/vmkit` y no en `aba-rust`, cambia `aba-rust\vm` por
`wt\vmkit\vm`.

## 2. Crear la VM (una sola vez)

Descarga a mano la ISO de Windows 11 **en inglés (English, United States)** desde la web de
Microsoft. Guárdala, por ejemplo, en `C:\ISOs\Win11.iso`. El idioma importa: el kit lee la
salida de `sc.exe` y `auditpol`, que cambia con el idioma de Windows. Con un Windows en
español, esas comprobaciones fallarían en las dos rondas.

**PowerShell como administrador en el PC:**

```powershell
# Activa Hyper-V (Windows 11 Pro). Después pide reiniciar.
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
```

Reinicia y, de nuevo, **PowerShell como administrador en el PC:**

```powershell
$vm = 'ABA-Test'
# Red interna: la VM no llega a internet. Tu PC y la VM sí se ven entre sí (cada uno
# coge una dirección 169.254.x.x); lo que frena ese tráfico es el firewall de tu PC.
# Si no quieres ni eso, usa -SwitchType Private (ver el final de este documento).
New-VMSwitch -Name 'ABA-Interna' -SwitchType Internal

New-VM -Name $vm -Generation 2 -MemoryStartupBytes 4GB -SwitchName 'ABA-Interna' `
  -NewVHDPath "C:\Hyper-V\$vm.vhdx" -NewVHDSizeBytes 64GB
Set-VMProcessor -VMName $vm -Count 2
# Memoria fija: así las medidas de RAM son estables.
Set-VMMemory -VMName $vm -DynamicMemoryEnabled $false
# Windows 11 necesita TPM y arranque seguro.
Set-VMKeyProtector -VMName $vm -NewLocalKeyProtector
Enable-VMTPM -VMName $vm
Set-VMFirmware -VMName $vm -SecureBootTemplate 'MicrosoftWindows'
Add-VMDvdDrive -VMName $vm -Path 'C:\ISOs\Win11.iso'
Set-VMFirmware -VMName $vm -FirstBootDevice (Get-VMDvdDrive -VMName $vm)
# Nada de instantáneas automáticas.
Set-VM -Name $vm -AutomaticCheckpointsEnabled $false
# Sin copia de archivos desde el PC salvo cuando la actives tú (paso 3).
Get-VMIntegrationService -VMName $vm | Where-Object { $_.Id -like '*6C09BB55-D683-4DA0-8931-C9BF705F6480' } | Disable-VMIntegrationService
# Sin sesión mejorada: sin portapapeles ni carpetas compartidos. Ojo: afecta a
# todas las VM de este PC. Para volver a activarla: -EnableEnhancedSessionMode $true.
Set-VMHost -EnableEnhancedSessionMode $false
Start-VM -Name $vm
vmconnect.exe localhost $vm
```

En la ventana de la VM:

1. Comprueba en el menú **Ver** que **Sesión mejorada** está desmarcada.
2. Instala Windows 11 con una **cuenta local con contraseña**. La contraseña no puede quedar
   vacía: PowerShell Direct (paso 6) no acepta cuentas sin contraseña. Como no hay internet, en la pantalla de red
   elige "No tengo internet". Si no aparece, pulsa Shift+F10 y escribe `OOBE\BYPASSNRO`; en
   las versiones más nuevas, `start ms-cxh:localonly`.
3. Deja Windows Defender como venga, activado. Si pone en cuarentena algún simulador,
   apúntalo: ese dato también sirve.

## 3. Copiar los archivos dentro de la VM

**PowerShell como administrador en el PC**, con la VM encendida y con la sesión iniciada:

```powershell
$vm = 'ABA-Test'; $drop = 'C:\abavm-drop'
$gsi = Get-VMIntegrationService -VMName $vm | Where-Object { $_.Id -like '*6C09BB55-D683-4DA0-8931-C9BF705F6480' }
$gsi | Enable-VMIntegrationService
Get-ChildItem $drop -Recurse -File | ForEach-Object {
  Copy-VMFile -Name $vm -SourcePath $_.FullName -DestinationPath ('C:\abavm' + $_.FullName.Substring($drop.Length)) `
    -FileSource Host -CreateFullPath -Force
}
$gsi | Disable-VMIntegrationService
```

Dentro de la VM tiene que quedar: `C:\abavm\go\aba.exe`, `C:\abavm\rust\aba.exe`,
`C:\abavm\sims\*.exe` y `C:\abavm\kit\*.ps1`.

## 4. Crear la instantánea limpia

Hazla con los archivos ya copiados y **antes de instalar ningún ABA**.

**PowerShell como administrador en el PC:**

```powershell
Checkpoint-VM -Name 'ABA-Test' -SnapshotName 'limpio'
```

## 5. Ronda de Go

Dentro de la VM, abre PowerShell **como administrador** (clic derecho → Ejecutar como
administrador) y ejecuta:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\abavm\kit\run-round.ps1 -Impl go
```

Tarda unos 35 minutos: 12 son la medición en reposo. Para una prueba rápida, añade
`-IdleMinutes 1 -SettleSeconds 20`, pero entonces los números de RAM y CPU no sirven.

Los resultados quedan en `C:\abavm\kit\results\go\`:

| Archivo | Contenido |
|---|---|
| `summary.json` | Por escenario: cada comprobación (true o false) y el resultado normalizado (tipo, nivel y acciones de la alerta; congelado; bloqueado; filtros WFP) |
| `metrics.json` | RAM y CPU en reposo, y latencias |
| `meta.json` | Versión, hash, cómo se lanzaron los simuladores y pasos omitidos |
| `log.txt` | Todo lo que salió por pantalla |
| `raw\` | JSON de cada alerta, páginas de informe, `state.json`, `config.json`, `service.log`, salida de cada comando, logs de los simuladores y filtros WFP |

## 6. Sacar los resultados de Go al PC

Hazlo **antes de restaurar la instantánea**: al restaurarla se borran.

**PowerShell como administrador en el PC.** PowerShell Direct funciona sin red. Te pedirá el
usuario y la contraseña de la cuenta local de la VM, y los escribes tú:

```powershell
$s = New-PSSession -VMName 'ABA-Test' -Credential (Get-Credential)
New-Item -ItemType Directory -Force 'C:\abavm-results' | Out-Null
Copy-Item -FromSession $s 'C:\abavm\kit\results\go' -Destination 'C:\abavm-results' -Recurse -Force
Remove-PSSession $s
```

Solo saques resultados (JSON, texto y HTML), nunca ejecutables.

## 7. Volver a la instantánea limpia

**PowerShell como administrador en el PC:**

```powershell
Restore-VMCheckpoint -VMName 'ABA-Test' -Name 'limpio' -Confirm:$false
Start-VM -Name 'ABA-Test'
```

## 8. Ronda de Rust

Igual que la de Go. Dentro de la VM, en PowerShell como administrador:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\abavm\kit\run-round.ps1 -Impl rust
```

Después saca los resultados como en el paso 6, cambiando `go` por `rust`, y restaura la
instantánea como en el paso 7.

## 9. Comparar

En el PC (no necesita administrador; solo lee):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File 'C:\Users\ikerm\Desktop\Aplicaciones\A better Antivirus\aba-rust\vm\compare.ps1' -Results C:\abavm-results
```

- **Comportamiento:** muestra los campos que cambian entre Go y Rust. Con `-All` muestra
  todos. No compara ids, horas, pids ni hashes. Las rutas de los cebos ya vienen cambiadas
  por su id (`<bait:desktop-passwords>`), porque cada instalación elige nombres distintos.
- **Comprobaciones que fallan en las dos rondas:** salen aparte. Que Go y Rust coincidan no
  significa que estén bien.
- **Métricas:** RAM y CPU en reposo y latencias, con una columna `Rust<=Go` y el objetivo del
  plan (15 MB o menos en reposo). Solo son informativas. Con `-StrictMetrics`, las métricas
  peores también hacen fallar la comparación.
- **Código de salida:** 0 si se comportan igual, 1 si hay diferencias y 2 si falta una carpeta
  de resultados.

Una diferencia también puede venir del propio entorno, no del código. Si una diferencia te
extraña, repite esa ronda desde la instantánea antes de culpar al port.

## Si algo falla

- **"This is not a Hyper-V VM"**: `run-round.ps1` solo funciona dentro de la VM. Es a propósito.
- **"ABA is already installed here"**: restaura la instantánea `limpio`.
- **Los simuladores no arrancan o no hay alertas:** se lanzan como usuario normal con una
  tarea programada temporal. Para eso hace falta que hayas iniciado sesión en la VM. Para
  probar sin ese paso, añade `-NoLimited` (se lanzan como administrador). Queda anotado en
  `meta.json`, así que compara solo rondas lanzadas igual.
- **Se queda la red cortada:** ejecuta `& 'C:\Program Files\File Access Monitor\aba.exe' release`
  o restaura la instantánea.

## Si quieres probar malware real (lo haces tú, no Claude)

Claude no descarga ni ejecuta malware. Si lo pruebas tú, hazlo solo en esta VM y con estas
precauciones:

1. Usa un conmutador **privado**, que ni siquiera habla con tu PC:
   `New-VMSwitch -Name 'ABA-Privada' -SwitchType Private` y
   `Connect-VMNetworkAdapter -VMName 'ABA-Test' -SwitchName 'ABA-Privada'`. También puedes
   desconectar la red del todo con `Disconnect-VMNetworkAdapter -VMName 'ABA-Test'`.
2. Mantén la sesión básica (sin sesión mejorada) y la copia de archivos desactivada, como en
   el paso 2.
3. Mete la muestra con `Copy-VMFile`, activando y desactivando la copia como en el paso 3. No
   abras la muestra nunca en el PC.
4. Saca solo texto (JSON, logs) por PowerShell Direct. Después restaura `limpio`.
5. Si la VM hace algo raro, apágala con `Stop-VM -Name 'ABA-Test' -TurnOff` y restaura la
   instantánea.
