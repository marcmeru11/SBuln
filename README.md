# SBuln

SBuln es una herramienta local para inventariar paquetes instalados y relacionarlos con vulnerabilidades conocidas. Combina una CLI y una aplicación de escritorio Tauri sobre un núcleo Rust compartido. El estado actual está centrado en Debian, Ubuntu y distribuciones derivadas compatibles con `dpkg`.

El proyecto sigue la dirección definida en el documento de alcance VulnScope Project Overview & Technical Scope: detectar software, mostrar hallazgos rastreables y facilitar su comprensión. El alcance actual todavía no incluye la remediación ni el soporte de Windows.

## Estado del proyecto

La base funcional de inventario y análisis está implementada para Linux con `dpkg`. El hito de gestión 0.2 está cubierto por las funciones presentes en el código: historial y comparación de inventarios, filtros, métricas, NVD y CISA KEV. El MVP 0.1 queda **parcial** porque aún faltan selección de componentes y exportación a archivos.

Los checks de este README indican implementación visible en el repositorio; no implican que cada flujo haya sido validado en todas las distribuciones.

## Funciones disponibles

- Descubre paquetes binarios instalados mediante `dpkg-query` y guarda nombre, versión, ecosistema e identidad PURL cuando puede determinarla.
- Detecta Debian, Ubuntu y derivados declarados con `ID` o `ID_LIKE` en `/etc/os-release`.
- Consulta OSV por paquetes fuente y enriquece los hallazgos con CVSS de NVD e información de explotación de CISA KEV.
- Presenta vulnerabilidades agrupadas por paquete, con severidad, CVSS, referencias, CVE reconocible y estado de explotación.
- Permite buscar por paquete o identificador y filtrar por severidad y explotación. Los resultados se ordenan por prioridad y se cargan en páginas de 50.
- Mantiene historial de inventarios, incluidos paquetes añadidos, eliminados y versiones cambiadas; muestra hasta 30 escaneos.
- Guarda informes e inventarios localmente en SQLite cifrado con SQLCipher. La clave se conserva en Secret Service del escritorio, no junto a la base.
- Incluye CLI para inventario, historial y análisis, con salida JSON para inventario y análisis.
- Ofrece interfaz de escritorio Tauri con idioma español/inglés y tema claro/oscuro.
- No requiere privilegios para inventariar ni realiza cambios en el sistema.

## Roadmap

### 0.1 — MVP de inventario y análisis inicial · Parcial

- [x] Inventario local en una plataforma: Linux Debian/Ubuntu mediante `dpkg`.
- [x] Mostrar paquetes instalados en la interfaz de escritorio.
- [x] CLI para inventario y consulta por nombre.
- [x] Consultar OSV y mostrar hallazgos con identificadores de vulnerabilidad.
- [x] Guardar inventario e informes en la base local.
- [x] Producir salida JSON en la CLI para inventario y análisis.
- [ ] Seleccionar paquetes concretos para analizar; actualmente el análisis cubre el inventario compatible.
- [ ] Exportar informes a archivos JSON, CSV o HTML; hoy `--json` escribe JSON en stdout.
- [ ] Completar pruebas automatizadas de normalización, rangos afectados y adaptadores.

### 0.2 — Gestión · Implementado

- [x] Resumen visual de hallazgos por severidad y vulnerabilidades explotadas.
- [x] Historial de escaneos de inventario.
- [x] Comparar cada inventario con el anterior y contar paquetes nuevos, eliminados o con cambio de versión.
- [x] Buscar hallazgos y filtrar por severidad y explotación.
- [x] Enriquecer resultados de OSV con NVD y CISA KEV.
- [x] Conservar los hallazgos en caché local y consultarlos por páginas.

### 0.3 — Remediación · Pendiente

- [ ] Encontrar versiones corregidas en fuentes fiables, incluidas las alertas de las distribuciones.
- [ ] Explicar la confianza y evidencia de cada asociación entre paquete y CVE.
- [ ] Generar recomendaciones y un plan de reparación con vista previa.
- [ ] Detectar posibles efectos sobre dependencias y compatibilidad.
- [ ] Ejecutar cambios solo después de autorización explícita.
- [ ] Volver a analizar y registrar el resultado de una reparación.

### 0.4 — Multiplataforma y distribución · Pendiente

- [ ] Añadir adaptador de inventario para Windows (Registry, AppX/MSIX y fuentes acordadas).
- [ ] Ampliar Linux a RPM, pacman, Flatpak y Snap.
- [ ] Añadir iconos de aplicaciones y paquetes.
- [ ] Publicar y verificar instaladores y binarios para las plataformas objetivo.
- [ ] Añadir checksums y firma de artefactos cuando la distribución lo permita.

### Futuro

- [ ] Monitorización periódica configurable.
- [ ] Exportación SBOM SPDX y CycloneDX.
- [ ] Análisis de dependencias de proyectos, Docker, plugins e integración CI/CD.
- [ ] Añadir fuentes como RustSec y avisos específicos de distribuciones según cobertura.

## Arquitectura actual

La CLI y la interfaz de escritorio usan servicios y modelos del mismo núcleo Rust. Las interfaces invocan adaptadores de plataforma y almacenamiento; la lógica de inventario y análisis no depende del frontend.

```text
CLI ───────────────┐
                   ├── Core Rust ── Linux/dpkg
Desktop (Tauri) ───┘       │        OSV / NVD / CISA KEV
                           └── SQLite + SQLCipher
```

La estructura está organizada como módulos dentro de un crate para mantener el prototipo sencillo. El PDF propone React + TypeScript y una separación potencial en crates; la aplicación actual usa JavaScript, HTML y CSS sin React ni TypeScript, y todavía no necesita dividir el código en múltiples crates.

- `src/core/`: modelos, puertos y servicios de inventario y análisis.
- `src/adapters/linux/`: descubrimiento con `dpkg-query`.
- `src/adapters/vulnerabilities/`: cliente OSV y enriquecedores NVD/CISA KEV.
- `src/adapters/storage/`: historial, caché de informes y persistencia SQLite/SQLCipher.
- `src/interfaces/`: entrada de CLI y comandos Tauri.
- `frontend/`: estado, vista, controlador y estilos de la interfaz.

## Requisitos

- Rust y Cargo (edición 2024).
- Linux Debian/Ubuntu o derivado compatible con `dpkg-query` para el inventario actual.
- Conexión a Internet para consultar OSV, NVD y CISA KEV.
- Secret Service del escritorio disponible y desbloqueado para abrir la base cifrada.
- Para compilar la aplicación Tauri en Debian 12 / Ubuntu 24.04 o posterior, instala las dependencias de sistema:

```sh
sudo apt install pkg-config libglib2.0-dev libgtk-3-dev libwebkit2gtk-4.1-dev \
  build-essential curl wget file libxdo-dev libssl-dev gnome-keyring \
  libayatana-appindicator3-dev librsvg2-dev
cargo install tauri-cli --version 2.13.1 --locked
```

## Uso

```sh
# Inventario (también lo guarda en el historial)
cargo run -- inventory

# Buscar por nombre o pedir salida JSON
cargo run -- inventory --search firefox
cargo run -- inventory --json

# Historial de hasta 30 escaneos
cargo run -- history

# Analizar paquetes compatibles y mostrar informe o JSON
cargo run -- analyze
cargo run -- analyze --json

# Comprobar conectividad y mapeo de resultados OSV con un caso conocido
cargo run -- check-osv

# Abrir la aplicación de escritorio
cargo tauri dev
# Alternativa para entornos con variables GTK heredadas
./scripts/dev-linux.sh
```

`cargo run -- inventory --json` y `cargo run -- analyze --json` escriben JSON en stdout; los mensajes de estado pueden aparecer en stderr. `check-osv` necesita conexión a Internet y valida una coincidencia conocida de OpenSSL Debian.

Se puede definir `NVD_API_KEY` para ampliar el límite de consultas de NVD. Sin una clave, NVD enriquece como máximo 500 CVE por ejecución; el estado del análisis informa el límite aplicado.

## Datos y privacidad

La base se guarda en `$XDG_DATA_HOME/sbuln/inventory.sqlite3`, o en `~/.local/share/sbuln/inventory.sqlite3` si `XDG_DATA_HOME` no está definido. La clave aleatoria se almacena en Secret Service. La aplicación no necesita privilegios para leer el inventario y no ejecuta actualizaciones ni otras reparaciones.

Si encuentra una base SQLite sin cifrar de una versión anterior, SBuln intenta migrarla a SQLCipher y verifica la copia cifrada antes de reemplazarla. Si no puede recuperar la clave o completar la migración, se detiene y conserva la base original.

Los diagnósticos se escriben en `$XDG_STATE_HOME/sbuln/sbuln.log`, o en `~/.local/state/sbuln/sbuln.log` si la variable no está definida, y también se envían a stderr. Registran fuentes, páginas, duración y errores; no guardan la lista de paquetes ni respuestas completas de APIs en el log.

## Limitaciones conocidas

- Solo hay descubrimiento de paquetes Debian/Ubuntu mediante `dpkg`; aplicaciones instaladas fuera de ese gestor no forman parte del inventario.
- No hay adaptador Windows ni soporte para RPM, pacman, Flatpak o Snap.
- La asociación de vulnerabilidades depende de la identidad PURL disponible y de los datos publicados por OSV. No se debe interpretar la ausencia de hallazgos como una garantía de que un paquete sea seguro.
- NVD y KEV enriquecen coincidencias encontradas por OSV; no son motores de descubrimiento independientes en esta versión.
- No hay recomendaciones ni ejecución de remediaciones.
- No permite seleccionar explícitamente componentes para analizar ni exportar informes a archivos.

## Principios de seguridad

SBuln prioriza el análisis local, la transparencia de las fuentes y los permisos mínimos. Los resultados externos se conservan con fuente y fecha. Cualquier futura acción que modifique el sistema deberá mostrar lo que va a hacer y pedir autorización explícita; no se eliminará ni actualizará software automáticamente por aparecer como vulnerable.
