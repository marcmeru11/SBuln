# SBuln

SBuln es una herramienta local para inventariar software instalado y relacionarlo con vulnerabilidades conocidas. Combina una CLI y una aplicación de escritorio Tauri sobre un núcleo Rust compartido. Linux Debian/Ubuntu ofrece el flujo completo actual; Windows ya tiene un adaptador inicial de inventario para Registry y AppX/MSIX.

El proyecto sigue la dirección definida en el documento de alcance VulnScope Project Overview & Technical Scope: detectar software, mostrar hallazgos rastreables y facilitar su comprensión. La versión actual es **0.3.1**. La rama 0.3 añade evaluación y aplicación controlada de actualizaciones en Linux Debian/Ubuntu; la versión 0.3.1 incorpora la actualización de seguridad en lote, una autorización PolicyKit por lote y la sincronización de inventario, vulnerabilidades y cola de remediación después de instalar. El trabajo multiplataforma de 0.4 separa adaptadores de inventario, almacenamiento y operaciones por sistema.

## Estado del proyecto

La base funcional de inventario y análisis está implementada para Linux con `dpkg`. El hito de gestión 0.2 está cubierto por las funciones presentes en el código: historial y comparación de inventarios, filtros, métricas, NVD y CISA KEV. El MVP 0.1 queda **parcial** porque aún faltan selección de componentes y exportación a archivos.

Los checks de este README indican implementación visible en el repositorio; no implican que cada flujo haya sido validado en todas las distribuciones.

## Funciones disponibles

- Descubre paquetes binarios Linux mediante `dpkg-query` y guarda nombre, versión, ecosistema e identidad PURL cuando puede determinarla.
- En Windows descubre aplicaciones clásicas desde las claves Registry Uninstall de usuario y equipo y aplicaciones AppX/MSIX del usuario actual; las conserva con fabricante y ruta cuando están disponibles.
- Detecta Debian, Ubuntu y derivados declarados con `ID` o `ID_LIKE` en `/etc/os-release`.
- Consulta OSV por paquetes fuente y enriquece los hallazgos con CVSS de NVD e información de explotación de CISA KEV.
- Presenta vulnerabilidades agrupadas por paquete, con severidad, CVSS, referencias, CVE reconocible y estado de explotación.
- Permite buscar por paquete o identificador y filtrar por severidad y explotación. Los resultados se ordenan por prioridad y se cargan en páginas de 50; las listas de inventario, remediación, limpieza e historiales también tienen paginación.
- Mantiene historial de inventarios, incluidos paquetes añadidos, eliminados y versiones cambiadas; muestra hasta 30 escaneos.
- Guarda informes e inventarios localmente en SQLite cifrado con SQLCipher. La clave se conserva en Secret Service del escritorio, no junto a la base.
- Incluye CLI para inventario, historial y análisis, con salida JSON para inventario y análisis.
- Ofrece interfaz de escritorio Tauri con idioma español/inglés y tema claro/oscuro; muestra y habilita funciones según las capacidades del adaptador de plataforma.
- Conecta hallazgos con una cola de planes de remediación y consulta el detalle actual del aviso OSV.
- Compara versión corregida y candidata Debian, simula apt y bloquea planes sin evidencia o que propongan quitar paquetes.
- Permite aplicar la versión candidata tras confirmación de SBuln y autorización PolicyKit; reanaliza y muestra historial local de ejecuciones.
- No requiere privilegios para inventariar. Solo ejecuta una actualización tras confirmación explícita y autorización de PolicyKit.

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

### 0.3.1 — Remediación y actualizaciones de seguridad · Implementado

- [x] Pestaña Remediación conectada a Vulnerabilidades mediante una cola de revisión.
- [x] Mostrar el total de hallazgos CVE en la navegación y añadir un paquete completo desde Vulnerabilities.
- [x] Resumir cada paquete de Remediation por recuentos de CVE según gravedad y permitir quitar el paquete completo de la cola.
- [x] Agrupar la cola de remediación por paquete y evaluar juntos sus CVE seleccionados.
- [x] Añadir Actualizaciones de seguridad: analizar el inventario completo, evaluar paquetes vulnerables y actualizar en lote los que tengan candidata apt segura.
- [x] Mostrar progreso por paquete, errores individuales y paginación; pedir autorización antes de instalar y mantener el historial de remediación.
- [x] Simular y aplicar en una única transacción apt el lote de Actualizaciones de seguridad, con una sola autorización PolicyKit.
- [x] Tras el lote, actualizar inventario y análisis de vulnerabilidades y quitar de Remediation los paquetes completados.
- [x] Guardar checkpoints cifrados del análisis de actualizaciones y reanudar paquetes pendientes durante la hora siguiente sin repetir el análisis completo.
- [x] Consultar OSV con la versión candidata del paquete y comparar en lote los avisos que deja de reportar.
- [x] Comprobar que `apt` ofrezca una versión estrictamente más nueva y que la simulación instale esa candidata.
- [x] Ejecutar una simulación de `apt` por paquete y mostrar los CVE que la candidata cubre, los ya corregidos y los que siguen sin solución confirmada.
- [x] Bloquear el upgrade si la candidata no es más nueva, no cubre CVE, no aparece en la simulación o apt propone retirar paquetes.
- [x] Bloquear planes cuya simulación de `apt` proponga quitar paquetes.
- [x] Revalidar inventario y candidata al aplicar; ejecutar el paquete y versión aprobados mediante `pkexec` y `apt-get` tras confirmación explícita.
- [x] Tratar como completados los paquetes que una actualización anterior del lote ya dejó en la candidata o una versión superior; revalidar la simulación actual sin permitir retiradas.
- [x] Preparar y aplicar secuencialmente los planes elegibles de la cola, una actualización por paquete, con confirmación conjunta y autorización PolicyKit por paquete.
- [x] Reanalizar después de una actualización exitosa, indicar si OSV sigue reportando el hallazgo y guardar resultado y salida en SQLite cifrado.
- [x] Usar registros de paquetes Debian/Ubuntu de OSV para rangos afectados y correcciones propias de la distribución.
- [x] Mostrar una pestaña independiente de limpieza con la lista y simulación completa de `apt autoremove`; aplicar solo tras revisión y autorización PolicyKit.

### 0.4 — Multiplataforma y distribución · En curso

- [x] Añadir adaptador Windows para Registry Uninstall y AppX/MSIX.
- [x] Usar rutas de datos y logs específicas por plataforma y un almacén nativo de credenciales para SQLCipher.
- [x] Preparar empaquetado de Windows MSI y NSIS y mostrar solo las acciones que el adaptador puede ejecutar.
- [ ] Añadir asociación de vulnerabilidades de Windows basada en identidad verificable (CPE/NVD y ecosistemas de componentes compatibles); no inferir que una app está limpia cuando OSV no tiene un PURL compatible.
- [ ] Añadir evaluación, simulación y actualización segura de aplicaciones compatibles mediante WinGet. WinGet deberá distinguir aplicaciones registradas de paquetes con identidad WinGet y revalidar el plan antes de ejecutar.
- [ ] Añadir un método de limpieza de Windows basado en evidencia de dependencias; no usar una limpieza genérica que pueda retirar aplicaciones necesarias.
- [ ] Ampliar Linux a RPM, pacman, Flatpak y Snap.
- [ ] Añadir extracción de iconos de ejecutables y AppX/MSIX.
- [ ] Publicar y verificar instaladores y binarios para las plataformas objetivo.
- [ ] Añadir checksums y firma de artefactos cuando la distribución lo permita.

### Futuro

- [ ] Monitorización periódica configurable.
- [ ] Exportación SBOM SPDX y CycloneDX.
- [ ] Análisis de dependencias de proyectos, Docker, plugins e integración CI/CD.
- [ ] Añadir fuentes como RustSec y avisos específicos de distribuciones según cobertura.

## Arquitectura actual

La CLI y la interfaz de escritorio usan servicios y modelos del mismo núcleo Rust. Las interfaces invocan adaptadores de plataforma y almacenamiento; la lógica de inventario y análisis no depende del frontend. `PlatformAdapter` combina `SoftwareDiscovery` con metadatos de capacidades, y `CurrentDiscovery` selecciona la implementación nativa durante la compilación. Hoy las operaciones de paquetes siguen implementadas solo para apt; cada backend futuro debe proporcionar sus propias operaciones de evaluación, simulación y ejecución antes de habilitar sus acciones en la interfaz.

```text
CLI ───────────────┐
                   ├── Core Rust ── Platform adapters
Desktop (Tauri) ───┘       ├── Linux: dpkg, apt, PolicyKit
                           ├── Windows: Registry + AppX/MSIX inventory
                           ├── OSV / NVD / CISA KEV
                           └── SQLite + SQLCipher + native credential store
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
- Linux Debian/Ubuntu o derivado compatible con `dpkg-query`, o Windows con PowerShell para el inventario Registry/AppX.
- Conexión a Internet para consultar OSV, NVD y CISA KEV.
- Secret Service del escritorio disponible y desbloqueado para abrir la base cifrada.
- Para aplicar una remediación 0.3: `apt-get`, `apt-cache`, `dpkg-query` y `pkexec` con PolicyKit en la sesión de escritorio. Sin esos componentes, el análisis y la vista de planes siguen disponibles, pero no la ejecución.
- El análisis OSV requiere identidades PURL de ecosistemas compatibles. Los registros Registry/AppX de Windows todavía no tienen un mapeo fiable a avisos; SBuln informa cuántos elementos omitió y no los presenta como software sin vulnerabilidades. En Windows las pestañas de remediación, actualización y limpieza permanecen ocultas hasta completar proveedores seguros.
- Para compilar la aplicación Tauri en Debian 12 / Ubuntu 24.04 o posterior, instala las dependencias de sistema:

```sh
sudo apt install pkg-config libglib2.0-dev libgtk-3-dev libwebkit2gtk-4.1-dev \
  build-essential curl wget file libxdo-dev libssl-dev gnome-keyring \
  libayatana-appindicator3-dev librsvg2-dev
cargo install tauri-cli --version 2.13.1 --locked
```

- Para compilar Windows, instala Rust/Cargo, Microsoft C++ Build Tools, WebView2 y Tauri CLI. Ejecuta `.\scripts\build-windows.ps1` desde PowerShell; el perfil genera MSI y NSIS en `target/release/bundle/`. El workflow de CI compila y ejecuta las pruebas en Linux y Windows.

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

# Compilar MSI y NSIS desde una consola PowerShell en Windows
.\scripts\build-windows.ps1
```

`cargo run -- inventory --json` y `cargo run -- analyze --json` escriben JSON en stdout; los mensajes de estado pueden aparecer en stderr. `check-osv` necesita conexión a Internet y valida una coincidencia conocida de OpenSSL Debian.

Se puede definir `NVD_API_KEY` para ampliar el límite de consultas de NVD. Sin una clave, NVD enriquece como máximo 500 CVE por ejecución; el estado del análisis informa el límite aplicado.

## Datos y privacidad

La base se guarda en `$XDG_DATA_HOME/sbuln/inventory.sqlite3`, o en `~/.local/share/sbuln/inventory.sqlite3` si `XDG_DATA_HOME` no está definido. La clave aleatoria se almacena en Secret Service. La aplicación no necesita privilegios para leer el inventario; solo el paso de reparación puede solicitar autorización mediante PolicyKit.

Si encuentra una base SQLite sin cifrar de una versión anterior, SBuln intenta migrarla a SQLCipher y verifica la copia cifrada antes de reemplazarla. Si no puede recuperar la clave o completar la migración, se detiene y conserva la base original.

Los diagnósticos se escriben en `$XDG_STATE_HOME/sbuln/sbuln.log`, o en `~/.local/state/sbuln/sbuln.log` si la variable no está definida, y también se envían a stderr. Registran fuentes, páginas, evaluación por paquete, simulaciones apt, duración y errores; no guardan la lista de paquetes ni respuestas completas de APIs en el log.

## Limitaciones conocidas

- En Linux solo hay descubrimiento de paquetes Debian/Ubuntu mediante `dpkg`; aplicaciones instaladas fuera de ese gestor no forman parte del inventario.
- El inventario Windows cubre claves estándar Uninstall de HKLM/HKCU y paquetes AppX/MSIX del usuario actual; todavía no enumera Winget como fuente independiente ni todos los contextos de usuario del equipo.
- Vulnerabilidades, remediación, actualizaciones de seguridad y limpieza con acciones autorizadas siguen disponibles únicamente en Linux Debian/Ubuntu. En Windows el análisis OSV omite entradas sin PURL y deja constancia de ello; no equivale a un resultado limpio.
- No hay adaptador Windows ni soporte para RPM, pacman, Flatpak o Snap.
- La asociación de vulnerabilidades depende de la identidad PURL disponible y de los datos publicados por OSV. No se debe interpretar la ausencia de hallazgos como una garantía de que un paquete sea seguro.
- NVD y KEV enriquecen coincidencias encontradas por OSV; no son motores de descubrimiento independientes en esta versión.
- Las recomendaciones y reparaciones solo cubren paquetes `dpkg` con evidencia OSV y simulación apt suficientes; casos ambiguos quedan bloqueados para revisión.
- La cola de remediación y los resultados de acciones se conservan en SQLite cifrado.
- La evaluación depende de los campos `affected` y `fixed` publicados por OSV. Los backports con versiones de distribución pueden quedar bloqueados si no existe un mapeo inequívoco entre la versión fuente corregida y la candidata binaria.
- La aplicación consume los datos Debian/Ubuntu a través de OSV; no descarga directamente los feeds nativos del Debian Security Tracker ni de Ubuntu.
- La simulación de `apt` informa cambios de dependencias, pero no puede garantizar compatibilidad de aplicaciones.
- La ejecución usa `pkexec` y requiere un entorno de escritorio con autorización gráfica; la CLI aún no ofrece remediación.
- No permite seleccionar explícitamente componentes para analizar ni exportar informes a archivos.

## Principios de seguridad

SBuln prioriza el análisis local, la transparencia de las fuentes y los permisos mínimos. Los resultados externos se conservan con fuente y fecha. Cualquier futura acción que modifique el sistema deberá mostrar lo que va a hacer y pedir autorización explícita; no se eliminará ni actualizará software automáticamente por aparecer como vulnerable.
