# aba-rust

Port a Rust (solo Windows) de ABA, "A Better Antivirus".

## Licencia y origen

Este proyecto es un **trabajo derivado** de
[vulnix0x4/a-better-antivirus](https://github.com/vulnix0x4/a-better-antivirus),
commit `b2bbf14` (11-dic-2026). Copyright (C) 2026 Vulnix.

El código original (motor, servicio y CLI) es GPL-3.0, así que este port también lo es:
ver [LICENSE](LICENSE). Los cambios del port se publican bajo la misma licencia.

### Lo que upstream no publica

Los binarios oficiales de ABA 0.12.3 no salen del código público (`b2bbf14`), sino de
una revisión privada (`6d51bcb`) con paquetes que no están en GitHub: en `aba.exe`
activity, appsec, clientfix, defblind, dnsclient, elevtrap, hosted, netshield, pehash,
people, safefile, sysenv, takedown, tour, undo, watchdog, weekly y whatsnew; en
`aba-app.exe` appapi, i18n y tray. Este port los reconstruye a partir de los binarios
oficiales (desensamblado con `tools/`), así que esa parte es una reconstrucción, no
una traducción de código fuente: donde el binario no dejaba claro un detalle, el
código lo marca con `// guess:`.

### La ventana `aba-app.exe`

Como la original (Wails), es una ventana WebView2 sin marco que muestra **la página de
upstream**: su HTML, JS, CSS y traducciones. Todo lo que hay detrás de la página (el
puente `window.go.main.API`, la vista de datos, las acciones, el guard, las
preferencias, la bandeja) está en Rust.

La página no está en este repositorio. `build.rs` la saca al compilar de un
`aba-app.exe` oficial (variable `ABA_UPSTREAM_APP`, o la instalación en
`C:\Program Files\File Access Monitor`) y la deja en `frontend/` (ignorada por git).
El `aba-app.exe` compilado la lleva dentro: esa página y sus textos son de upstream
(licencia `LICENSE-APP.md`: uso libre, sin garantía), no GPL de este port.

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
