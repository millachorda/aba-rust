# Tareas fáciles para Codex

Repo Rust (Windows). En `src/cli/closed_hooks.rs` hay funciones que devuelven
`Err(missing(...))`. Rellena SOLO estas tres, usando código que ya existe en el repo:

1. `bait_replant(id)`: vuelve a plantar el cebo `id`. Busca cómo lo hace ya
   `aba bait add` / el servicio (`src/baits/`, `src/cli/commands.rs`) y reutilízalo.
2. `learn_trust(ids)`: confía en las sugerencias con esos IDs. Mira
   `src/appapi/views_trust.rs` (IDs de sugerencia) y cómo `aba trust` añade reglas
   a `cfg.ignore` (`src/cli/commands.rs`, `config::save_config`).
3. `alerts_done(alert, step, undo)`: marca (o desmarca si `undo`) el paso `step`
   del checklist de la alerta. Mira `src/appapi/alert_todo.rs` (`step_key`) y
   `src/alerts.rs` (cómo se guarda una alerta).

Reglas:
- No toques `src/bin/aba-app`, `src/undo`, ni nada que haga restore.
- No ejecutes `C:\Program Files\File Access Monitor\*.exe` ni nada que pida admin.
- Al terminar: `powershell -NoProfile -File .\ci.ps1` debe decir `CI OK`.
- Un commit por tarea, mensaje en español, sin push.
- Si una tarea no está clara, déjala con el `missing(...)` y explica por qué en el commit.
