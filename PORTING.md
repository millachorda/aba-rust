# Convenciones del port

Reglas fijas para todos los módulos. Si un paquete necesita saltarse una, se apunta en
`PORT-STATUS.md`.

## Estructura

- Un módulo por paquete Go de `internal/`: `src/<pkg>.rs`, o `src/<pkg>/mod.rs` si el Go
  tiene varios archivos grandes. Los nombres de archivo siguen a los del Go.
- Lo exportado en Go (mayúscula) es `pub`. Lo no exportado es privado o `pub(crate)`.
  Sin `allow(dead_code)` general.
- Nombres en `snake_case`. Tipos que chocan con el prelude de Rust se renombran
  (`provenance.Result` es `provenance::Provenance`) y se apunta aquí. Hechos: `netrec.Send`→`Sent`,
  `netrec.Result`→`QueryResult`, `recorder.Result`→`Answer`, `doctor.Result`→`Finding`,
  `autopsy.IOC*`→`Ioc*`, `classify.Final`→`r#final`.
- Los comentarios del Go se conservan, traducidos a doc-comments.

## Tipos

- Rutas: `String` / `&str`, igual que el Go. `crate::gofs` tiene `filepath.Dir/Base/Ext/Rel/
  Match/Glob/Walk` de Go (`gofs::j` es `Join`): usarlo en vez de escribir copias. `paths::join` y `paths::clean_lexical` son
  `filepath.Join` y `filepath.Clean` de Go para Windows, portados a mano.
- Errores: `anyhow::Result` donde el Go devuelve `error` con `%w`. Los errores Win32 son
  `windows::core::Error`, que se pueden bajar con `downcast_ref` (el `errors.Is` de Go).
- Tiempo: `chrono::DateTime<chrono::Local>`. El `time.Time{}` cero de Go es `Option::None`.
  En JSON, `time.Time` de Go sale en RFC 3339 con nanosegundos y zona; `chrono` con
  `serde` da lo mismo. Comprobar con los tests de cada paquete que serializa.
- JSON: cada `json:"x,omitempty"` de Go es `#[serde(rename = "x",
  skip_serializing_if = ...)]`. Estos archivos son el contrato con `aba-app.exe` y con
  las pruebas diferenciales. Ojo: Go escapa `<`, `>` y `&` en JSON y `serde_json` no.
- Usar `crate::gojson` para JSON compatible con Go: `#[serde(with = "crate::gojson::gotime")]`
  en cada `time.Time`, `gojson::marshal`/`marshal_indent` al escribir (escapa `<>&` como Go),
  `deserialize_with = "crate::gojson::null_default"` en slices/mapas, `BTreeMap` para mapas
  (Go ordena las claves). Un slice Go sin `omitempty` que queda nil si está vacío (se llena
  con `append`) se escribe `null`: `serialize_with = "crate::gojson::nil_if_empty"`.
- HTTP: siempre `crate::httpx::agent(timeout)` (ureq + SChannel + proxy del entorno, como
  `net/http` de Go en Windows). Nunca peticiones reales en tests: servidor en 127.0.0.1.
- Cancelación (`context.Context` de Go): `Arc<AtomicBool>` o un método `cancel()`; si una
  función Go devuelve `ctx.Err()`, documentar qué devuelve la Rust.
- Palabras reservadas: el nombre Go con `r#` (`r#final`, `r#in`) salvo que se anote otro.
- Structs FFI: los del crate `windows` (`WINTRUST_DATA`, `EVENT_RECORD`...), no copias a
  mano. Solo se declaran a mano si el crate no los trae.

## Tests

- Primero se traducen los `_test.go`, luego el código.
- Tests que tocan estado real del sistema (portapapeles, perfiles y navegadores reales,
  oplocks sobre cebos reales, SCM, HKLM, WFP, NRPT, política de auditoría, registro de
  Seguridad) llevan `#[ignore = "VM only"]`. **Nunca** se ejecutan en el PC del usuario:
  ahí está activo el ABA Go, que congela lo que toca sus cebos. `ci.ps1` no pasa
  `--ignored`.
- No escribir enteros en el código tokens de bots de Telegram, webhooks de Discord ni otras
  firmas típicas de stealers: Windows Defender puso en cuarentena un binario de test por eso.
  Montarlos en tiempo de ejecución (`format!` con trozos).
- Tests que necesitan admin y no tocan nada de lo anterior: `#[ignore = "admin"]`.
- Un test Go reescrito (no traducido 1:1) se apunta en `PORT-STATUS.md`.

## Toolchain

`rust-toolchain.toml` fija `stable-x86_64-pc-windows-msvc`: el toolchain `gnu` por
defecto de este PC no trae `dlltool`, que el crate `windows` necesita.

## Orden real de port (por dependencias del código Go, no por el plan)

| Ola | Paquetes |
|---|---|
| 1 | paths, platform, provenance, origin, detect, etw, logx, winsec |
| 2 | config, session, minertrap, svcctl, procinfo (+ stub machmem), netguard |
| 3 | canary, baits, classify, instant, netrec, evtlog |
| 4 | alerts, recorder, clipbait, doctor |
| 5 | autopsy, trust |
| 6 | engine, report, respond |
| 7 | notify |
| 8 | install |
| 9 | update, ui |
| 10 | service (+ stubs eswatch/fanwatch) |
| 11 | cli, `src/main.rs` |

## Encargo para un subagente que porta un paquete

1. Trabaja solo en tu worktree (`..\wt\<pkg>`, rama `port/<pkg>`). Solo tocas
   `src/<pkg>.rs` o `src/<pkg>/`, la línea `pub mod <pkg>;` de `src/lib.rs` y, si hace
   falta, dependencias o features de `Cargo.toml`. Nada más.
2. Lee el Go en `..\..\aba-go\internal\<pkg>\` (ignora `_darwin`, `_linux`, `!windows`) y
   sus `_test.go`. Lee los módulos Rust ya portados que uses: su API es la del Go en
   `snake_case`.
3. Traduce primero los tests, luego el código. API pública = la del Go en `snake_case`,
   mismos nombres de campos y mismos `json` tags.
4. `.\ci.ps1` en verde (fmt, clippy `-D warnings`, test). Luego un commit en tu rama.
5. Devuelve: API pública (firmas), tests reescritos o marcados `ignore` y por qué, y
   cualquier duda de diseño.

Prohibido, sin excepción:
- Ejecutar el `aba` Go, `aba.exe` instalado, o cualquier cosa de `aba-go`.
- Leer, abrir o listar cebos o carpetas reales del usuario: perfiles de navegador,
  carteras, `%APPDATA%`, `%LOCALAPPDATA%` (salvo `%TEMP%`), Recent, Escritorio, Documentos. El ABA Go
  activo congela y corta lo que los toque. Los tests usan solo carpetas temporales.
- Cambiar estado del sistema: servicios (sobre todo `FileAccessMonitor`), registro HKLM,
  WFP, firewall, NRPT, DNS, política de auditoría, SACLs fuera de temporales, portapapeles.
  Esos tests llevan `#[ignore = "VM only"]` y no se ejecutan.
- Pedir o usar permisos de administrador. Ejecutar `--ignored`.
- Subir nada a internet.
