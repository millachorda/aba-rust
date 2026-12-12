# Convenciones del port

Reglas fijas para todos los módulos. Si un paquete necesita saltarse una, se apunta en
`PORT-STATUS.md`.

## Estructura

- Un módulo por paquete Go de `internal/`: `src/<pkg>.rs`, o `src/<pkg>/mod.rs` si el Go
  tiene varios archivos grandes. Los nombres de archivo siguen a los del Go.
- Lo exportado en Go (mayúscula) es `pub`. Lo no exportado es privado o `pub(crate)`.
  Sin `allow(dead_code)` general.
- Nombres en `snake_case`. Tipos que chocan con el prelude de Rust se renombran
  (`provenance.Result` es `provenance::Provenance`) y se apunta aquí.
- Los comentarios del Go se conservan, traducidos a doc-comments.

## Tipos

- Rutas: `String` / `&str`, igual que el Go. `paths::join` y `paths::clean_lexical` son
  `filepath.Join` y `filepath.Clean` de Go para Windows, portados a mano.
- Errores: `anyhow::Result` donde el Go devuelve `error` con `%w`. Los errores Win32 son
  `windows::core::Error`, que se pueden bajar con `downcast_ref` (el `errors.Is` de Go).
- Tiempo: `chrono::DateTime<chrono::Local>`. El `time.Time{}` cero de Go es `Option::None`.
  En JSON, `time.Time` de Go sale en RFC 3339 con nanosegundos y zona; `chrono` con
  `serde` da lo mismo. Comprobar con los tests de cada paquete que serializa.
- JSON: cada `json:"x,omitempty"` de Go es `#[serde(rename = "x",
  skip_serializing_if = ...)]`. Estos archivos son el contrato con `aba-app.exe` y con
  las pruebas diferenciales. Ojo: Go escapa `<`, `>` y `&` en JSON y `serde_json` no.
- Structs FFI: los del crate `windows` (`WINTRUST_DATA`, `EVENT_RECORD`...), no copias a
  mano. Solo se declaran a mano si el crate no los trae.

## Tests

- Primero se traducen los `_test.go`, luego el código.
- Tests que tocan estado real del sistema (portapapeles, perfiles y navegadores reales,
  oplocks sobre cebos reales, SCM, HKLM, WFP, NRPT, política de auditoría, registro de
  Seguridad) llevan `#[ignore = "VM only"]`. **Nunca** se ejecutan en el PC del usuario:
  ahí está activo el ABA Go, que congela lo que toca sus cebos. `ci.ps1` no pasa
  `--ignored`.
- Tests que necesitan admin y no tocan nada de lo anterior: `#[ignore = "admin"]`.
- Un test Go reescrito (no traducido 1:1) se apunta en `PORT-STATUS.md`.

## Toolchain

`rust-toolchain.toml` fija `stable-x86_64-pc-windows-msvc`: el toolchain `gnu` por
defecto de este PC no trae `dlltool`, que el crate `windows` necesita.
