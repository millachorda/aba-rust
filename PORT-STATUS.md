# Estado del port Go a Rust

Origen: `aba-go`, commit `b2bbf14`. Plan completo: `../aba-rust-PLAN.md`.

**Aviso:** el código público `b2bbf14` no es lo que se publica como 0.12.3. Los binarios
oficiales salen de una revisión privada (`6d51bcb`) con paquetes cerrados. Lo de las fases
0-8 traduce el código público; la sección "Paquetes cerrados de la 0.12.3" reconstruye el
resto desde los binarios.

Líneas Go aproximadas, solo lo que se porta: sin archivos `_darwin`, `_linux` ni con
`//go:build !windows` o `darwin`. "Tests" son líneas de `_test.go`.

Estados: `pendiente`, `en curso`, `portado` (tests unitarios en verde, sin probar en VM),
`hecho` (además verificado en VM y en pruebas diferenciales), `stub` (solo la interfaz
mínima que usan otros).

El orden real de port sigue las dependencias del código, no las fases del plan: ver
"Orden real de port" en `PORTING.md`.

## Fase 0: preparación

| Tarea | Estado | Notas |
|---|---|---|
| Estructura Cargo | hecho | Un paquete, un módulo por paquete Go. Motivo en README.md |
| Licencia GPL-3.0 y aviso de trabajo derivado | hecho | LICENSE copiada tal cual; `GPL-3.0-only` (upstream no dice "or later") |
| CI local (`ci.ps1`) | hecho | fmt + clippy `-D warnings` + test |
| Git | hecho | Repo propio en `aba-rust`, sin remoto |

## Fase 1: capa 0 (sin dependencias internas)

| Paquete | Líneas Go | Tests Go | Estado | Notas |
|---|---:|---:|---|---|
| paths | 176 | 38 | portado | `filepath.Clean`/`Join` de Go portados a mano (`clean_lexical`, `join`); `file_info` compartido con provenance |
| platform | 52 | 0 | portado | `ErrUnsupported` es el tipo `Unsupported` |
| provenance | 297 | 81 | portado | `Result` se llama `Provenance`. Tests de firma reales (cmd.exe) pasan |
| origin | 255 | 162 | portado | `bplist.go` no se porta (solo macOS) |
| detect | 101 | 0 | portado | `Access.time` es `Option<DateTime<Local>>` |
| etw | 420 | 32 | portado | Structs del crate `windows`; el handler va a `Session::read` (trait `Handler`) en vez de campos `OnEvent`/`OnLost` |
| logx | 37 | 0 | portado | `Printf` es `printf(format_args!)` o macro `logf!` |
| winsec | 383 | 14 | portado | Tests de SACL y política de auditoría: solo lógica (necesitan admin) |

## Fase 2: capa 1

| Paquete | Líneas Go | Tests Go | Estado | Notas |
|---|---:|---:|---|---|
| config | 994 | 179 | portado | `gojson` (JSON como Go) nació aquí y es módulo común. Posible bug upstream conservado: `"responses": {}` no borra los defaults |
| canary | 84 | 46 | portado | HTTP vía `httpx` (SChannel + proxy del entorno) |
| session | 389 | 104 | portado | Lanzar procesos devuelve `(usize, Option<Error>)` como Go. `escape_arg` revisado contra `syscall.EscapeArg` |
| minertrap | 1271 | 667 | portado | TLS con `rustls`+`ring` (Go solo aceptaba también TLS 1.0/1.1: un minero solo-1.0 no se cazaría). NRPT sin probar (VM) |
| svcctl | 330 | 116 | portado | SCM en crudo. Install/start/stop/harden sin ejecutar (VM) |

## Fase 3: capa 2

| Paquete | Líneas Go | Tests Go | Estado | Notas |
|---|---:|---:|---|---|
| machmem | 0 | 0 | stub | No hace falta en Windows: solo lo usa `autopsy_darwin.go` |
| procinfo | 1783 | 540 | portado | `sha2` para SHA-256. Tests sobre procesos que el test lanza |
| baits | 2971 | 1500 | portado | `gofs` (filepath de Go) nació aquí y es módulo común. Nombres y SQLite byte a byte; contenido aleatorio como Go |
| classify | 647 | 295 | portado | `Final` es `r#final`. `Glob` conserva bug Go con no-ASCII. `reasons` vacío = `null` |
| instant | 678 | 617 | portado | Tests de oplock reales en temporales. Cambio: pánico en cualquier callback se registra (Go tumbaba el servicio) |

## Fase 4: capa 3

| Paquete | Líneas Go | Tests Go | Estado | Notas |
|---|---:|---:|---|---|
| alerts | 586 | 153 | portado | Funciones de archivo con gemelo `*_in(dir)` para tests |
| netguard | 349 | 68 | portado | IDs de reglas WFP iguales a las del Go (SHA-1 de nombres de capa). Nada de WFP ejecutado (VM) |
| recorder | 550 | 189 | portado | `Result`→`Answer`. Lógica en memoria, 11 tests 1:1 |
| netrec | 1130 | 432 | portado | `Send`→`Sent`, `Result`→`QueryResult`. Watcher ETW sin ejecutar (admin) |
| clipbait | 2102 | 1300 | portado | Cripto a mano como Go (`num-bigint`). 14 tests de portapapeles/keeper `ignore` (VM) |
| evtlog | 307 | 117 | portado | Suscripción al registro de Seguridad sin ejecutar (admin) |
| trust | 158 | 73 | portado |  |

## Fase 5: capa 4

| Paquete | Líneas Go | Tests Go | Estado | Notas |
|---|---:|---:|---|---|
| autopsy | 3203 | 1179 | portado | zip/tar/flate2. URL parse de Go a mano. IOC byte a byte con Go. `run_with_system_hooks` ignorado (VM) |
| respond | 241 | 0 | portado | Todo toca WFP/procesos/servicio: solo test de lógica pura |
| report | 474 | 337 | portado | Escapado de html/template a mano; golden trazado a mano: falta comparar con Go real en la VM |
| notify | 1053 | 329 | portado | Cliente HTTP propio con DialCache (sin proxy, como Go). SMTP a mano sobre native-tls (+timeout 20 s, Go no tiene). Popups/toasts bloqueados en tests; `toast_manual` ignorado |

## Fase 6: capa 5

| Paquete | Líneas Go | Tests Go | Estado | Notas |
|---|---:|---:|---|---|
| engine | 2969 | 3195 | portado | 107 tests con `Ops` falso. Mapas Go→BTree (orden fijo). `process_details` sin test |
| install | 1304 | 332 | portado | Registro de "Apps instaladas" y accesos directos idénticos a Go; tests en clave HKCU temporal. Pasos reales sin ejecutar (VM) |
| doctor | 321 | 0 | portado | `Result`→`Finding`. `run`/`fix` sin ejecutar (tocan servicio y política de auditoría) |
| update | 437 | 393 | portado | ed25519 con `ring`, misma clave. Port fiel a `update.go` (GitHub, 1 clave). Ojo: el `install.ps1` del mismo commit upstream usa 3 claves y `update.abetterantivirus.com`: incoherencia upstream, su test Go ya falla. `apply` sin ejecutar (VM) |

## Fase 7: capa 6

| Paquete | Líneas Go | Tests Go | Estado | Notas |
|---|---:|---:|---|---|
| eswatch | 0 | 0 | stub | No aplica: solo macOS |
| fanwatch | 0 | 0 | stub | No aplica: solo Linux |
| service | 2659 | 19 | portado | SCM con `windows` crate (controles 128/129). `SvcOps` con `Weak<Server>` (sin ciclos). Pánicos de hilos `safe` registrados; pánico del bucle principal = salida 1 (recuperación SCM). `Version` vía `set_version`. Sin deadline de 15 min/2 min en actualizaciones (timeout httpx 5 min). Nada ejecutado: VM. RAM en reposo sin medir |
| ui | 1856 | 532 | portado | crossterm solo (sin ratatui: las pantallas de Go son strings, los tests los comparan). `form.rs` sustituye huh (sin equivalente Go). Detalles de lipgloss/huh de memoria: maquetación exacta sin comparar con Go. `drive` reescrito sin pausas; mitad del test sin admin ignorada (VM) |
| cli | 3641 | 204 | portado | clap builder solo para partir la línea; `cobra.rs` reproduce a mano ayuda, uso, errores y `--version` de cobra (textos de memoria de cobra v1.10.2: comparar en la VM). Test que coteja nombres y flags con el Go. Sin `aba completion`. Sin plazo de 15 min en `aba update` ni de 30 s en `aba phone test`. 4.ª copia privada de `escape_arg` |
| cmd/aba | 19 | 0 | portado | `src/main.rs`: versión por `ABA_VERSION` al compilar (`dev` si no) |

## Fase 8: instalador e integración

| Tarea | Estado | Notas |
|---|---|---|
| `installer/aba.iss` | portado | Copia del Go (llama a `aba.exe install`, no instala nada propio); ruta de `miner-pools.txt` a `src\minertrap`. `build/main.go` → `installer\build.ps1` (mismo flujo: tipo de máquina PE, staging x64+Arm64, ISCC, firma, SHA-256). Sin compilar: ISCC no instalado aquí |
| `install.ps1` | retirado | Instalaba el Go oficial de upstream y `aba-app.exe`. En el port, `aba install` (o `ABA-Setup.exe` con `installer\build.ps1`) instala el binario local. `aba-app.exe` (la ventana propia del port) va junto a `aba.exe`: `cargo build --release` construye los dos, y Setup lo lleva |
| `internal/integration` (724 líneas de tests) | portado | `tests/*_windows.rs`: 5 tests `VM only`, 2 `manual` (navegadores reales). Hijo de `TestMain` = test `read_helper` con variables de entorno. `holdOplock` → `instant::arm`. Gates `ABA_INTEGRATION`/`ABA_BROWSER_TEST` conservados. Ninguno ejecutado |
| Contrato con `aba-app.exe` | hecho (ventana propia) | No se usa el `aba-app.exe` cerrado de upstream (ni se ejecuta ni se lee). El port trae el suyo: `src/bin/aba-app` (eframe/egui con glow, bandeja Win32 propia con `Shell_NotifyIconW`, sin crate `tray-icon`) sobre la biblioteca: `ui::load_status`, `config::Public` (modo limitado: solo cuentas), `alerts`, `svcctl`. Pantallas con la misma estructura, navegación y textos que la app de upstream (sus capturas en `aba-go/docs/`), dibujos propios procedurales: Home (Protected, cebos sobre la red, dial de nivel, Traps, Run the safe test, Lately at the baits), Frozen (Kill it → `kill`, Unfreeze once → `resume`, It's mine → `trust` siempre que `trust::rule` encuentre una regla segura (sin firmar: fijado a la huella o a la línea de órdenes); línea de tiempo), informe (What <exe> did, Do these now, Where it was sending; Save → `export-ioc`, Look again → `autopsy --now`), History, Baits, Trusted (`ignore remove`), Settings (nivel vía `aba configure`, interruptores `instant/clipboard/miners/recorder`, teléfono, actualizaciones, arranque con la sesión). Sin la píldora de sitios bloqueados: el backend no tiene ese dato. Lógica de textos en `src/app/view.rs` con tests. Bandeja: icono por estado, menú Open/Check now/Quit, aviso de alerta nueva; cerrar la ventana la deja en la bandeja. `--demo`, `--demo-limited` y `--snapshot` (PNG sin ventana) no tocan el sistema. `aba install` copia `aba-app.exe` si está junto a `aba.exe` y lo arranca al iniciar sesión (`HKCU\...\Run` "A Better Antivirus" = `"<app>" --tray`, el HKCU de quien instala); `aba-app.off` junto a `aba.exe` o en la carpeta del programa lo deja fuera y se recuerda ahí. El acceso del menú Inicio abre la ventana si está instalada. `aba uninstall` quita el valor Run y cierra la ventana antes de borrar. La actualización automática no actualiza la ventana (pendiente). Falta probarlo en la VM |

## Tests reescritos, no traducidos

Tests Go que dependen de algo exclusivo de Go y se reescriben con la misma intención.

| Paquete | Test Go | Qué cambia y por qué |
|---|---|---|
| session | `TestMain` (hijo) | Hijo = test ignorado con variable de entorno en el bloque de entorno del hijo |
| instant | `TestMain`, tests de watcher | Hijo vía test con env; cada test de watcher se reejecuta solo en un binario nuevo; 3 reintentos en tests de ghost/pinpoint (ruido de otros procesos) |
| alerts | `late_service_save...` | Carpeta pasada a `*_in` en vez de cambiar `%ProgramData%` |
| baits | varios | Program Files falso vía thread-local en vez de variables de entorno |
| minertrap | `Fuzz*`, `TestPoolNamesNotCompiledIn` | Fuzz como tests con semillas; escaneo de `src/**/*.rs` |
| netrec | `cost`, `dump` | Sin `MemStats`/`hex.Dump` (admin, ignorados) |
| clipbait | `TestMain`, `system_windows_test.go` | Roles hijo como tests ignorados; test de servicio SYSTEM no portado (admin) |
| etw | `TestLayouts` | Comprueba los tipos del crate `windows` |
| minertrap | `trap_dns_and_recent_names` | Reintenta hasta 20 puertos si el TCP del puerto DNS lo ocupa otro test en paralelo |
| procinfo | `autopsy_of_self` | Hasta 5 lecturas de memoria (páginas que liberan otros tests en paralelo) |
| autopsy | varios | Tokens de bot y webhooks montados en tiempo de ejecución (Defender); sin el test de permisos de la carpeta de pruebas (solo fuera de Windows) |
| engine | todos | `Ops` falso; goroutines → `thread::scope`; `DecideInstantOpWhy(…,0)` → `Op::Read` |
| report | `TestShowPage…`, tokenizer | Tokenizer HTML y cliente HTTP mínimos a mano; `show_with` con navegador falso |
| notify | variables de paquete | `show_autopsy_with`/`from_alert_on` reciben lo que Go cambiaba en globales |
| install | app entry | Clave temporal `HKCU\Software\ABA-test-<pid>-…` (no `Uninstall`) y menú Inicio temporal |
| update | `fakeReleases` | `Source` privado en vez de globales; servidor HTTPS falso con rustls+rcgen; test de `install.ps1` ignorado (VM) |
| ui | `drive` | Teclas directas al formulario, sin pausas; mitad del test sin admin ignorada (VM) |
| service | (sin tests Go) | `service_test.rs` nuevo: FNV, throttle, intents, línea de salud |
| cli | `TestShowPage…`, help | `show_page_to` con escritor y navegador falso; test nuevo que coteja nombres y flags con el Go |
| integration | `TestMain` | Hijo = test `read_helper` con variables de entorno; `holdOplock` → `instant::arm` |

## Paquetes cerrados de la 0.12.3 (reconstruidos desde los binarios)

Sin código fuente: desensamblado de `aba.exe` y `aba-app.exe` 0.12.3 con `tools/`. Lo que el
binario no dejaba claro va marcado `// guess:` en el código. Nada de esta tabla se ha probado
en la VM.

| Paquete | Estado | Notas |
|---|---|---|
| appapi (ventana) | portado | Vistas Snapshot, History, Locked, Trusted, Alert + informe, Baits, Catalog, Settings, NetShield; acciones (Prepare/Act/Progress) que llaman a `aba.exe --json --yes` |
| aba-app (main, i18n, tray) | portado | Ventana WebView2 (wry/tao) con la página de upstream sacada en `build.rs`; puente `window.go.main.API`, guard, CSP y cabeceras de la original, preferencias, instancia única, peticiones de apertura, `--tray` |
| CLI 0.12.3 | portado | `ioc`, `preset`, `agents`, `undo`, `netshield`, `canary`, `recent`, `tray`, `open-at-startup` y lo añadido a los demás; `--help` igual byte a byte salvo `install` (`--netshield`, `--undo`, `--user` sin portar) |
| netshield + dnsclient | portado | Filtro DNS con listas HaGeZi y regla NRPT. Un solo listener con la trampa de mineros. Lista de sufijos públicos reducida (guess) |
| undo | en curso | Copias de sombra (VSS) y su programa. **Restaurar está desactivado**: falta comprobar dueño, ACL y atributos (`checkRoot`, `sameAs`, `setAttrs`) |
| activity, whatsnew, tour | portado | Gráfico de 30 días, tarjetas de novedades y tour de bienvenida conectados a la ventana |
| safefile, pehash, sysenv, appsec, people, hosted, takedown, weekly, watchdog, elevtrap | portado | Módulos de biblioteca. `weekly` y `watchdog` ya los usa el servicio. `elevtrap` sin conectar: faltan `heardElevation`, `heardHijack`, `heardMock`, `heardTask` y `elevationHealth` del servicio |
| defblind | en curso | Vigilancia de Defender hecha; faltan `EnsureAudit` y `Remove` (auditoría de claves en `winsec`). Sin conectar al servicio: falta su parte del motor (`engine.handleBlind`, unos 19 KB de código máquina), que decide si hay alerta |
| clientfix | en curso | Solo el juicio de archivos; faltan `Find`, `Fix`, `Restore`, `Watch` y el resto |

Comandos cerrados: todos hacen ya su trabajo salvo `undo restore`, que se rechaza (ver undo).
`ioc`, `export-ioc --downloads`, `alerts done`, `canary on`, `bait replant`, `learn --trust` e
`ignore remove <id>` siguen el desensamblado de la 0.12.3. Borrar un webhook de verdad, crear
canary tokens y replantar cebos en un PC con ABA instalado no se ha probado. `bait replant` no
reparte los cebos entre varios usuarios (`people.FillOwners`), como el resto de cebos del port.

## Diferencias deliberadas con el Go

- **Actualizaciones (decisión de los jueces, 4 votos a 0):** el Go se actualiza desde `vulnix0x4/a-better-antivirus` con la clave de upstream. Portado tal cual, un build versionado del Rust se reemplazaría por el binario **Go** oficial. Ahora `update` solo funciona si se compila con `ABA_UPDATE_REPO` y `ABA_UPDATE_KEY` propios. Rechaza el repo y la clave de upstream, y sin canal no hace ninguna llamada de red: `updatable` = false, y `aba update` explica por qué. Tampoco se descarga la lista de pools de mineros: se usa la que se instala junto a `aba.exe`.

## Huecos conocidos frente al plan

- CPU en reposo: resuelto. `minertrap` espera en un solo `WSAPoll` sin timeout (antes sondeaba cada 25 ms). Medir en la VM.
- `aba completion` (comando oculto de cobra) no portado: necesitaría también `__complete`.
- El commit `Merge branch 'port/cli-tools'` no pasa clippy por sí solo (código muerto hasta la fusión de `cli-views`, el siguiente commit).

## Registro de sesiones

- 2026-12-12: Fase 0 completa.
- 2026-12-13: olas 7-11 portadas (notify, install, update, ui, service, cli, main), tests de integración e instalador. Todo el Go relevante portado; falta todo lo de la VM.
- 2026-12-13: revisión de interbloqueos (ninguno) y de pánicos en rutas del servicio (4 arreglados). Kit de VM en `vm/` (README, simuladores, `run-round.ps1`, `compare.ps1`), sin ejecutar. `cargo build --release` compila (aba.exe 10,4 MB).
- 2026-12-13: instalador x64 (`-X64Only`), enlaces al repo del port, actualizador cerrado sin canal propio, `minertrap` sin sondeo, plazos de Go restaurados (`httpx::with_deadline`), `escape_arg` y helper de registro únicos (`regkey`), CLI más fiel a cobra/pflag (elección de comando, bools de pflag, `%q`). Repo público: https://github.com/millachorda/aba-rust
- 2026-12-13: ventana `aba-app.exe` fusionada en master (13 rondas de revisión del diseño con capturas `--snapshot` fuera de pantalla; nota final 10/10 de los cuatro jueces). `ABA-Setup.exe` x64 rehecho con la ventana incluida (`build.ps1 -X64Only -App`) y subido a la pre-release v0.1.0. Sin probar todavía: la ventana real, la bandeja, las acciones elevadas, "Restart as administrator" y el instalador con la ventana; todo eso va a la VM.
- 2026-12-13: `aba-app.exe` rehecha pantalla a pantalla igual que la de upstream (Home, Frozen, informe, History, Baits, Trusted, Settings), con dibujos propios. Revisada solo con `--snapshot`; la ventana real y las acciones elevadas siguen sin probar.
- 2026-12-13: ventana `aba-app.exe` rehecha en funciones a partir de las capturas públicas de upstream (egui, gráficos propios). Fusionada (`5c333e5`) y `ABA-Setup.exe` sustituido en la pre-release v0.1.0 (SHA-256 `e06c220e…`). No era 1:1: la 0.12.3 oficial tiene paquetes cerrados que esa ventana no tenía.
- 2026-12-14: reconstrucción de la 0.12.3 oficial desde sus binarios. La ventana egui se sustituye por WebView2 con la página de upstream (como Wails); appapi, acciones, CLI 0.12.3, NetShield, undo (sin restaurar) y los paquetes cerrados portados. `ci.ps1` en verde (707 tests). Sin probar en la VM; el instalador no se ha rehecho.
- 2026-12-31: comandos cerrados que faltaban, sacados de `aba.exe` 0.12.3. El servicio ya no borra los pasos marcados ni los takedowns al volver a guardar una alerta (`alerts::merge`); `learn --days` admite 0-365 como el original; una sola implementación de las sugerencias de confianza (CLI y ventana).
- 2026-12-31: el servicio manda el resumen semanal, mantiene la tarea "ABA isn't running" y cuenta cada toque de cebo para el gráfico de 30 días. Desinstalar quita también esa tarea, la regla DNS y las listas de NetShield y las copias de undo de ABA (antes dejaba la regla DNS puesta). Sin probar en la VM.
