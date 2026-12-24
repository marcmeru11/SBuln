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
cargo run -- analyze
cargo run -- analyze --json
cargo run -- check-osv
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

El inventario no requiere privilegios ni realiza cambios en el sistema. Los escaneos, historial e informes de vulnerabilidades se guardan en una base SQLCipher en `$XDG_DATA_HOME/sbuln/inventory.sqlite3` o, si esa variable no está definida, en `~/.local/share/sbuln/inventory.sqlite3`. La clave aleatoria se guarda en el Secret Service de Linux (por ejemplo, GNOME Keyring o KWallet); SBuln no la escribe junto a la base ni en el repositorio. La sesión de escritorio debe tener el almacén de secretos disponible y desbloqueado.

Al abrir una base SQLite plaintext creada por versiones anteriores, SBuln la exporta a SQLCipher y verifica la copia cifrada antes de reemplazar el archivo. Si no puede acceder a la clave o completar la migración, se detiene y conserva la base original. El historial compara paquetes añadidos, eliminados y versiones cambiadas respecto al escaneo anterior.

El análisis lee la distribución de `/etc/os-release` y admite Debian, Ubuntu y derivados que declaren `ID_LIKE`. Consulta OSV con PURL de paquete fuente, ya que los avisos de Debian y Ubuntu se publican normalmente para el paquete fuente, no para cada paquete binario instalado. Si la distribución o algún paquete no se puede identificar, el inventario sigue disponible y el análisis falla explícitamente. La consulta procesa las páginas adicionales que OSV devuelva. Para evitar una petición HTTP por aviso, conserva los IDs que devuelve OSV e infiere el alias CVE cuando forma parte del ID. NVD y CISA KEV enriquecen coincidencias encontradas por OSV; sin `NVD_API_KEY`, NVD enriquece como máximo 500 CVE por ejecución y muestra ese límite en el estado del análisis. Los hallazgos se guardan normalizados en SQLite y se leen en páginas de 50, ordenadas por severidad, CVSS y explotación conocida. La búsqueda filtra por paquete, CVE o ID de aviso y se ejecuta en un hilo de fondo.

`cargo run -- check-osv` valida la conexión, la consulta PURL y el mapeo de resultados consultando una versión de OpenSSL de Debian 11 conocida por estar afectada por CVE-2022-0778. Sale con error si OSV no responde o no devuelve esa coincidencia. Requiere conexión a Internet. NVD respeta su límite público conservador; se puede proporcionar `NVD_API_KEY` para usar el límite de una cuenta con clave.

SBuln escribe diagnósticos de análisis en `$XDG_STATE_HOME/sbuln/sbuln.log` o, si no existe esa variable, en `~/.local/state/sbuln/sbuln.log`; también los envía a stderr. Se registran lotes, páginas, fuentes, duración y errores, sin guardar la lista de paquetes ni los resultados completos de la API.
