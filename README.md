# aba-rust

Port a Rust (solo Windows) de ABA, "A Better Antivirus".

## Licencia y origen

Este proyecto es un **trabajo derivado** de
[vulnix0x4/a-better-antivirus](https://github.com/vulnix0x4/a-better-antivirus),
commit `b2bbf14` (11-dic-2026). Copyright (C) 2026 Vulnix.

El código original (motor, servicio y CLI) es GPL-3.0, así que este port también lo es:
ver [LICENSE](LICENSE). Los cambios del port se publican bajo la misma licencia.

La ventana `aba-app.exe` **no** forma parte de este port: no está en el repositorio
original y su licencia (`LICENSE-APP.md`) no da su código.

## Estructura

Un solo paquete Cargo (`aba`) con `src/lib.rs` y `src/main.rs`, y un módulo por cada
paquete Go de `internal/`. Motivos:

- El Go solo tiene un binario (`cmd/aba`). `famsvc.exe` es una copia idéntica de
  `aba.exe` que ejecuta el servicio.
- Los paquetes Go están en `internal/`: nadie los usa desde fuera.
- Un workspace con ~38 crates sería casi todo `Cargo.toml` repetido y visibilidad
  `pub` entre crates sin ganar nada.

Coste: el compilador no impide que un módulo use otro de una capa posterior. El orden de
capas está en [PORT-STATUS.md](PORT-STATUS.md) y se respeta a mano. Si algún día compila
lento, los módulos grandes se pueden sacar a crates.

El tag Go `//go:build preview` es la feature Cargo `preview`. Los archivos `_windows`
pasan a `#[cfg(windows)]`; `_darwin`, `_linux` y `!windows` no se portan.

## CI local

```powershell
.\ci.ps1
```

Ejecuta `cargo fmt --check`, `cargo clippy -D warnings` y `cargo test`.
