# SBuln

Primera entrega de SBuln para Linux: inventario local de paquetes Debian mediante `dpkg-query`, con CLI e interfaz de escritorio Tauri.

## Estructura

- `src/core`: modelo normalizado, puertos de descubrimiento e historial, y servicios de inventario.
- `src/adapters/linux/dpkg.rs`: integración Linux con dpkg.
- `src/adapters/storage/sqlite_history.rs`: almacenamiento local de escaneos y sus paquetes.
- `src/interfaces/cli.rs`: salida de inventario para terminal.
- `src/interfaces/desktop.rs`: ventana Tauri y comando usado por la vista.
- `frontend`: interfaz organizada en modelo, vista y controlador.

## Uso

```sh
cargo run -- inventory
cargo run -- inventory --search firefox
cargo run -- inventory --json
cargo run -- history
cargo tauri dev
```

Para desarrollo, ejecuta `cargo tauri dev` o `./scripts/dev-linux.sh`. El script quita variables GTK heredadas que pueden interferir con WebKitGTK cuando la terminal se abrió desde una aplicación Snap. Para crear la aplicación instalable, ejecuta `cargo tauri build`.

La interfaz está separada en frontend (`model.js`, `view.js`, `controller.js`) y backend Rust (comando Tauri y adaptador dpkg). En Ubuntu 24.04 / Debian 12 o posterior, instala los requisitos de Tauri antes de compilar:

```sh
sudo apt install pkg-config libglib2.0-dev libgtk-3-dev libwebkit2gtk-4.1-dev \
  build-essential curl wget file libxdo-dev libssl-dev gnome-keyring \
  libayatana-appindicator3-dev librsvg2-dev
cargo install tauri-cli --version 2.13.1 --locked
```

El inventario no requiere privilegios ni realiza cambios en el sistema. Los escaneos e historial se guardan en una base SQLCipher en `$XDG_DATA_HOME/sbuln/inventory.sqlite3` o, si esa variable no está definida, en `~/.local/share/sbuln/inventory.sqlite3`. La clave aleatoria se guarda en el Secret Service de Linux (por ejemplo, GNOME Keyring o KWallet); SBuln no la escribe junto a la base ni en el repositorio. La sesión de escritorio debe tener el almacén de secretos disponible y desbloqueado.

Al abrir una base SQLite plaintext creada por versiones anteriores, SBuln la exporta a SQLCipher y verifica la copia cifrada antes de reemplazar el archivo. Si no puede acceder a la clave o completar la migración, se detiene y conserva la base original. El historial compara paquetes añadidos, eliminados y versiones cambiadas respecto al escaneo anterior. Cada paquete incluye nombre, versión, ecosistema Debian e identificador PURL; los campos que dpkg no proporciona quedan vacíos. NVD, CISA KEV y el análisis de vulnerabilidades siguen pendientes.
