# SBuln

Primera entrega de SBuln para Linux: inventario local de paquetes Debian mediante `dpkg-query`, con CLI e interfaz de escritorio Tauri.

## Estructura

- `src/core`: modelo normalizado, puerto de descubrimiento y servicio de inventario.
- `src/adapters/linux/dpkg.rs`: integración Linux con dpkg.
- `src/interfaces/cli.rs`: salida de inventario para terminal.
- `src/interfaces/desktop.rs`: ventana Tauri y comando usado por la vista.
- `frontend`: interfaz organizada en modelo, vista y controlador.

## Uso

```sh
cargo run -- inventory
cargo run -- inventory --search firefox
cargo run -- inventory --json
cargo tauri dev
```

Para desarrollo, ejecuta `cargo tauri dev` o `./scripts/dev-linux.sh`. El script quita variables GTK heredadas que pueden interferir con WebKitGTK cuando la terminal se abrió desde una aplicación Snap. Para crear la aplicación instalable, ejecuta `cargo tauri build`.

La interfaz está separada en frontend (`model.js`, `view.js`, `controller.js`) y backend Rust (comando Tauri y adaptador dpkg). En Ubuntu 24.04 / Debian 12 o posterior, instala los requisitos de Tauri antes de compilar:

```sh
sudo apt install pkg-config libglib2.0-dev libgtk-3-dev libwebkit2gtk-4.1-dev \
  build-essential curl wget file libxdo-dev libssl-dev \
  libayatana-appindicator3-dev librsvg2-dev
cargo install tauri-cli --version 2.13.1 --locked
```

El inventario no requiere privilegios ni realiza cambios en el sistema. Cada paquete incluye nombre, versión, ecosistema Debian e identificador PURL; los campos que dpkg no proporciona quedan vacíos. Consultas OSV, SQLite, historial y acciones para los elementos seleccionados son los siguientes incrementos.
