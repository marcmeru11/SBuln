import { model } from './model.js';

const text = {
  es: {
    continueSecurityUpdates: 'Continuar evaluación guardada', securityCheckpointRestored: count => `Se ha recuperado el progreso guardado (${count} paquetes). Puedes continuar; no se repetirá el análisis mientras tenga menos de una hora.`, securityEvaluatingPackage: (name, i, n) => `Evaluando ${name} · ${i}/${n}`, securityUpdatingPackage: (name, i, n) => `Actualizando ${name} · ${i}/${n}`, securityPreparingBatch: 'Preparando simulación conjunta…', securityUpdatingBatch: count => `Actualizando lote · ${count} paquetes`, securityBatchSimulation: 'Simulación completa de apt:', securityBatchSimulationTruncated: '[Vista recortada; la simulación completa se valida antes de instalar.]', securityBatchAlreadyCurrent: 'Los paquetes elegibles ya están actualizados. Se verificará el resultado.', securityVerifyingPackage: (name, i, n) => `Verificando ${name} · ${i}/${n}`, securityRefreshingData: 'Actualizando inventario y vulnerabilidades…', securityRefreshFailed: 'No se pudo completar el nuevo análisis de vulnerabilidades.',
    securityUpdates: 'Actualizaciones de seguridad', securityUpdatesEyebrow: 'MANTENIMIENTO', securityUpdatesSubtitle: 'Analiza el sistema y actualiza los paquetes vulnerables con una candidata segura.', analyzeAndUpdate: 'Analizar y actualizar', vulnerablePackages: 'PAQUETES VULNERABLES', fromLatestAnalysis: 'Del análisis completo', eligibleUpdates: 'ACTUALIZACIONES ELEGIBLES', safeSimulations: 'Candidata nueva y simulación segura', updatedPackages: 'ACTUALIZADOS', verifiedAfterUpdate: 'Comprobación puntual con OSV', securityUpdateSafetyTitle: 'Revisión y autorización', securityUpdateSafetyBody: 'Vulnasaur simula cada actualización y muestra los paquetes elegibles antes de pedir autorización al sistema.', securityScanStarting: 'Ejecutando el análisis completo de vulnerabilidades…', securityPlanProgress: (name, i, n) => `Evaluando ${name} · paquete ${i} de ${n}`, securityUpdateProgress: (name, i, n) => `Actualizando ${name} · paquete ${i} de ${n}`, securityPlanDetail: 'Consultando avisos, versión candidata y simulación de apt…', securityApplyDetail: 'Aplicando la actualización autorizada…', securityNoFindings: 'El análisis no encontró paquetes vulnerables.', securityNoEligible: 'No hay actualizaciones seguras disponibles para los paquetes vulnerables detectados.', securityConfirm: (count, names) => `Se actualizarán ${count} paquetes elegibles, uno a uno. El sistema puede solicitar autorización para cada paquete.\n\n${names}\n\n¿Continuar?`, securityComplete: (done, total) => `Proceso terminado: ${done} de ${total} paquetes actualizados.`, securityNoAnalysis: 'No hay análisis disponible.', securityPackageStatus: 'Estado', securityVulnerabilitiesCount: n => `${n} avisos`, securityEligible: 'Actualización disponible', securityUnavailable: 'Sin actualización aplicable', securityUpdatedTo: version => `Actualizado a ${version}`, securityStillVulnerable: count => `${count} avisos siguen presentes`, securityVerificationError: error => `No se pudo verificar: ${error}`, securityFailed: error => `Error: ${error}`, securityAnalyzing: 'Analizando…',
    updatingSelected: 'Actualizando paquetes…', verifyingRemediation: 'Verificando vulnerabilidades…',
    remediationVerifyingPackage: (name, index, total) => `Actualización de ${name} completada · verificando CVE · paquete ${index} de ${total}`,
    remediationScanRunning: 'Consultando OSV solo para este paquete actualizado…',
    remediationVerificationUnavailable: 'No se pudo completar la comprobación puntual con OSV.',
    packageUpdatedRemoved: (name, version) => `${name} se actualizó a ${version} y se quitó de Remediation.`,
    packageUpdatedRemovedVerified: (name, version, count) => `${name} se actualizó a ${version}, se quitó de Remediation y OSV ya no encuentra ${count} CVE seleccionados.`,
    packageUpdatedRemovedWithFindings: (name, version, count) => `${name} se actualizó a ${version} y se quitó de Remediation; OSV todavía encuentra ${count} CVE seleccionados.`,
    packageUpdatedVerificationFailed: (name, version, error) => `${name} se actualizó a ${version} y se quitó de Remediation, pero no se pudo verificar con OSV: ${error}`,
    packageUpdatedRemovalFailed: (name, version, error) => `${name} se actualizó a ${version}, pero no se pudo quitar de Remediation: ${error}`,
    packageUpdateFailed: (name, error) => `No se pudo actualizar ${name}: ${error}`,
    remediationPlanningPackage: (name, index, total) => `Analizando ${name} · paquete ${index} de ${total}`,
    remediationUpdatingPackage: (name, index, total) => `Actualizando ${name} · paquete ${index} de ${total}`,
    remediationPlanChecking: count => `Comprobando la candidata de apt y ${count} avisos de OSV (hasta 16 consultas en paralelo)…`,
    remediationUpdateRunning: 'Ejecutando la actualización autorizada y verificando el resultado…',
    remediationBulkFailed: 'No se encontró ninguna actualización aplicable. Revisa los errores de cada paquete.',
    removingPackage: 'Quitando paquete…',
    cleanup: 'Limpieza', cleanupEyebrow: 'MANTENIMIENTO', cleanupSafetyTitle: 'Revisión antes de retirar',
    cleanupSafetyBody: 'Vulnasaur muestra la simulación de apt. No se quitará nada hasta que revises la lista y autorices la operación.',
    cleanupCandidates: 'CANDIDATOS', cleanupResultsTitle: 'Paquetes propuestos por apt', cleanupCount: n => `${n} paquetes`,
    cleanupProposed: 'Propuesto por apt',
    selectedPackages: 'PAQUETES SELECCIONADOS', packagePlansHint: 'Un plan y una simulación por paquete',
    selectedFindings: 'CVE EN COLA', packageFindingsHint: 'Agrupados bajo su paquete instalado',
    readyPackages: 'ACTUALIZACIONES LISTAS', candidateCoverageHint: 'Candidata nueva que cubre CVE seleccionados',
    severityCritical: 'Críticas', severityHigh: 'Altas', severityMedium: 'Medias', severityLow: 'Bajas', severityUnknown: 'Sin gravedad',
    removePackageFromQueue: 'Quitar paquete',
    packageHistorySummary: (total, success, failed) => `${total} acciones · ${success} completadas · ${failed} fallidas`,
      inventory: 'Inventario', vulnerabilities: 'Vulnerabilidades', remediation: 'Remediación', addPackageFindings: 'Añadir este paquete', addingFindings: 'Añadiendo paquete…', addingFinding: 'Añadiendo…', addedTick: '✓ Añadido', removedTick: '✓ Quitado', resolveSelected: 'Actualizar paquetes elegibles', resolvingSelected: 'Preparando planes por paquete…', noEligiblePlans: 'No hay actualizaciones de paquete con evidencia suficiente para aplicar.', bulkConfirm: 'Se actualizarán secuencialmente los paquetes elegibles. PolicyKit podrá pedir autorización para cada paquete. Confirmar', remediationEyebrow: 'RESOLUCIÓN', remediationSubtitle: 'Evalúa y actualiza cada paquete una sola vez.', remediationPreviewTitle: 'Actualizaciones por paquete', remediationPreviewBody: 'Comprueba una versión candidata y simula una actualización por paquete. La aplicación requiere tu autorización.', addToRemediation: 'Añadir a remediación', removeFromRemediation: 'Quitar', clearQueue: 'Vaciar lista', remediationEmpty: 'Añade todos los CVE desde el botón de un paquete en Vulnerabilidades.', remediationSource: 'Hallazgo de análisis', remediationStatus: 'Pendiente de evaluación de solución', remediationSafety: 'No se ha aplicado ningún cambio.', evaluatePlan: 'Evaluar solución y simular apt', evaluatingPlan: 'Consultando avisos y simulando apt…', confidence: 'Confianza', evidence: 'Evidencia', plannedCommand: 'Comando que se solicitará', commandUnavailable: 'No hay una candidata segura; no se puede formar un comando.', aptPreview: 'Vista previa de apt (simulación, sin cambios)', applyUpgrade: 'Aplicar actualización con autorización del sistema', applyingUpgrade: 'Aplicando actualización…', remediationApplied: 'Actualización completada; reanalizando vulnerabilidades…', remediationFailed: 'La actualización no terminó correctamente.', verificationResolved: 'hallazgo resuelto según OSV', verificationStillPresent: 'el hallazgo sigue presente', verificationUnknown: 'no se pudo verificar con OSV', remediationHistory: 'Historial reciente', noRemediationHistory: 'Aún no se han aplicado actualizaciones desde Vulnasaur.', fixedVersion: 'Versión corregida', actionSucceeded: 'Completada', actionFailed: 'Fallida', showOutput: 'Ver salida', historySaveFailed: 'No se pudo guardar el resultado', noCommandOutput: 'Sin salida del gestor de paquetes.', remediationError: 'No se pudo preparar la remediación', settings: 'Ajustes', settingsSubtitle: 'Personaliza la apariencia y el idioma.', appearanceHint: 'Elige el tema de la aplicación.', languageHint: 'Elige el idioma de la aplicación.', localReadOnly: 'Local · acciones aprobadas', preferences: 'Preferencias', appearance: 'Apariencia', light: 'Claro', dark: 'Oscuro', languageLabel: 'Idioma', inventoryEyebrow: 'SISTEMA', inventorySubtitle: 'Software instalado en este equipo.', refresh: 'Actualizar', installedPackages: 'PAQUETES INSTALADOS', scanState: 'ESTADO', packages: 'Paquetes', searchPackages: 'Buscar paquetes…', name: 'Nombre', version: 'Versión', identifier: 'Identificador', scanHistory: 'Historial de escaneos', dateUtc: 'Fecha (UTC)', added: 'Nuevos', changed: 'Cambios', removed: 'Quitados', securityEyebrow: 'SEGURIDAD', vulnerabilitySubtitle: 'Hallazgos agrupados por paquete.', analyze: 'Analizar', searchFindings: 'Buscar paquete o CVE…', loading: 'Cargando', updated: 'Actualizado', error: 'Error', loadPackages: 'Cargando paquetes instalados…', noPackages: 'No se encontraron paquetes.', packageCount: n => `${n.toLocaleString('es')} paquetes`, noHistory: 'Todavía no hay escaneos guardados.', noReport: 'Ejecuta un análisis para consultar OSV, NVD y CISA KEV.', loadingReport: 'Cargando análisis guardado…', noFindings: 'No hay hallazgos para mostrar.', resultCount: n => `${n.toLocaleString('es')} hallazgos`, finding: 'hallazgo', findings: 'hallazgos', exploited: 'Explotada', notExploited: 'Sin explotación conocida', noVersion: 'Versión desconocida', source: 'Fuente', openLink: 'Abrir aviso en el navegador', page: 'Página', noSeverity: 'Sin severidad', lastQuery: 'Consulta', analyzing: 'Analizando', querySources: 'Consultando OSV, NVD y CISA KEV', historyCount: 'Últimos 30', footer: 'Inventario local', ipcError: 'El puente IPC de Tauri no está disponible.'
  },
  en: {
    continueSecurityUpdates: 'Resume saved evaluation', securityCheckpointRestored: count => `Saved progress restored (${count} packages). You can continue without repeating the scan while it is less than one hour old.`, securityEvaluatingPackage: (name, i, n) => `Evaluating ${name} · ${i}/${n}`, securityUpdatingPackage: (name, i, n) => `Updating ${name} · ${i}/${n}`, securityPreparingBatch: 'Preparing combined simulation…', securityUpdatingBatch: count => `Updating batch · ${count} packages`, securityBatchSimulation: 'Full apt simulation:', securityBatchSimulationTruncated: '[Preview truncated; the complete simulation is validated before install.]', securityBatchAlreadyCurrent: 'The eligible packages are already up to date. Results will be verified.', securityVerifyingPackage: (name, i, n) => `Verifying ${name} · ${i}/${n}`, securityRefreshingData: 'Refreshing inventory and vulnerabilities…', securityRefreshFailed: 'The refreshed vulnerability analysis could not be completed.',
    securityUpdates: 'Security updates', securityUpdatesEyebrow: 'MAINTENANCE', securityUpdatesSubtitle: 'Scan the system and update vulnerable packages with a safe candidate.', analyzeAndUpdate: 'Scan and update', vulnerablePackages: 'VULNERABLE PACKAGES', fromLatestAnalysis: 'From full analysis', eligibleUpdates: 'ELIGIBLE UPDATES', safeSimulations: 'New candidate and safe simulation', updatedPackages: 'UPDATED', verifiedAfterUpdate: 'Targeted OSV check', securityUpdateSafetyTitle: 'Review and authorization', securityUpdateSafetyBody: 'Vulnasaur simulates each update and lists eligible packages before requesting system authorization.', securityScanStarting: 'Running the full vulnerability analysis…', securityPlanProgress: (name, i, n) => `Evaluating ${name} · package ${i} of ${n}`, securityUpdateProgress: (name, i, n) => `Updating ${name} · package ${i} of ${n}`, securityPlanDetail: 'Checking advisories, apt candidate, and simulation…', securityApplyDetail: 'Applying the authorized update…', securityNoFindings: 'The analysis found no vulnerable packages.', securityNoEligible: 'No safe updates are available for the vulnerable packages found.', securityConfirm: (count, names) => `${count} eligible packages will be updated one by one. The system may request authorization for each package.\n\n${names}\n\nContinue?`, securityComplete: (done, total) => `Finished: ${done} of ${total} packages updated.`, securityNoAnalysis: 'No analysis is available.', securityPackageStatus: 'Status', securityVulnerabilitiesCount: n => `${n} advisories`, securityEligible: 'Update available', securityUnavailable: 'No applicable update', securityUpdatedTo: version => `Updated to ${version}`, securityStillVulnerable: count => `${count} advisories still present`, securityVerificationError: error => `Could not verify: ${error}`, securityFailed: error => `Error: ${error}`, securityAnalyzing: 'Scanning…',
    updatingSelected: 'Updating packages…', verifyingRemediation: 'Verifying vulnerabilities…',
    remediationVerifyingPackage: (name, index, total) => `Update of ${name} completed · verifying CVEs · package ${index} of ${total}`,
    remediationScanRunning: 'Querying OSV for this updated package only…',
    remediationVerificationUnavailable: 'The targeted OSV check could not be completed.',
    packageUpdatedRemoved: (name, version) => `${name} was updated to ${version} and removed from Remediation.`,
    packageUpdatedRemovedVerified: (name, version, count) => `${name} was updated to ${version}, removed from Remediation, and OSV no longer reports ${count} selected CVEs.`,
    packageUpdatedRemovedWithFindings: (name, version, count) => `${name} was updated to ${version} and removed from Remediation; OSV still reports ${count} selected CVEs.`,
    packageUpdatedVerificationFailed: (name, version, error) => `${name} was updated to ${version} and removed from Remediation, but OSV verification failed: ${error}`,
    packageUpdatedRemovalFailed: (name, version, error) => `${name} was updated to ${version}, but could not be removed from Remediation: ${error}`,
    packageUpdateFailed: (name, error) => `Could not update ${name}: ${error}`,
    remediationPlanningPackage: (name, index, total) => `Checking ${name} · package ${index} of ${total}`,
    remediationUpdatingPackage: (name, index, total) => `Updating ${name} · package ${index} of ${total}`,
    remediationPlanChecking: count => `Checking the apt candidate and ${count} OSV advisories (up to 16 concurrent lookups)…`,
    remediationUpdateRunning: 'Running the authorized update and verifying the result…',
    remediationBulkFailed: 'No applicable updates were found. Review the errors for each package.',
    removingPackage: 'Removing package…',
    cleanup: 'Cleanup', cleanupEyebrow: 'MAINTENANCE', cleanupSafetyTitle: 'Review before removal',
    cleanupSafetyBody: 'Vulnasaur shows apt’s simulation. Nothing is removed until you review the list and authorize the operation.',
    cleanupCandidates: 'CANDIDATES', cleanupResultsTitle: 'Packages proposed by apt', cleanupCount: n => `${n} packages`,
    cleanupProposed: 'Proposed by apt',
    selectedPackages: 'SELECTED PACKAGES', packagePlansHint: 'One plan and simulation per package',
    selectedFindings: 'QUEUED CVEs', packageFindingsHint: 'Grouped under their installed package',
    readyPackages: 'UPDATES READY', candidateCoverageHint: 'New candidate covers selected CVEs',
    severityCritical: 'Critical', severityHigh: 'High', severityMedium: 'Medium', severityLow: 'Low', severityUnknown: 'Unknown',
    removePackageFromQueue: 'Remove package',
    packageHistorySummary: (total, success, failed) => `${total} actions · ${success} completed · ${failed} failed`,
      inventory: 'Inventory', vulnerabilities: 'Vulnerabilities', remediation: 'Remediation', addPackageFindings: 'Add this package', addingFindings: 'Adding package…', addingFinding: 'Adding…', addedTick: '✓ Added', removedTick: '✓ Removed', resolveSelected: 'Update eligible packages', resolvingSelected: 'Preparing package plans…', noEligiblePlans: 'No package updates have enough evidence to apply.', bulkConfirm: 'Eligible packages will be updated sequentially. PolicyKit may request authorization for each package. Confirm', remediationEyebrow: 'RESOLUTION', remediationSubtitle: 'Evaluate and update each package once.', remediationPreviewTitle: 'Package updates', remediationPreviewBody: 'Check a candidate version and simulate one update per package. Applying it requires your authorization.', addToRemediation: 'Add to remediation', removeFromRemediation: 'Remove', clearQueue: 'Clear list', remediationEmpty: 'Add all CVEs with a package button in Vulnerabilities.', remediationSource: 'Analysis finding', remediationStatus: 'Awaiting solution assessment', remediationSafety: 'No changes have been applied.', evaluatePlan: 'Evaluate solution and simulate apt', evaluatingPlan: 'Checking advisories and simulating apt…', confidence: 'Confidence', evidence: 'Evidence', plannedCommand: 'Command to be requested', commandUnavailable: 'No safe candidate is available; no command can be prepared.', aptPreview: 'apt preview (simulation, no changes)', applyUpgrade: 'Apply update with system authorization', applyingUpgrade: 'Applying update…', remediationApplied: 'Update completed; reanalyzing vulnerabilities…', remediationFailed: 'The update did not complete successfully.', verificationResolved: 'finding resolved according to OSV', verificationStillPresent: 'finding is still present', verificationUnknown: 'OSV verification unavailable', remediationHistory: 'Recent history', noRemediationHistory: 'No updates have been applied from Vulnasaur yet.', fixedVersion: 'Fixed version', actionSucceeded: 'Completed', actionFailed: 'Failed', showOutput: 'View output', historySaveFailed: 'Could not save result', noCommandOutput: 'No package manager output.', remediationError: 'Could not prepare remediation', settings: 'Settings', settingsSubtitle: 'Customize appearance and language.', appearanceHint: 'Choose the app theme.', languageHint: 'Choose the app language.', localReadOnly: 'Local · approved actions', preferences: 'Preferences', appearance: 'Appearance', light: 'Light', dark: 'Dark', languageLabel: 'Language', inventoryEyebrow: 'SYSTEM', inventorySubtitle: 'Software installed on this device.', refresh: 'Refresh', installedPackages: 'INSTALLED PACKAGES', scanState: 'STATUS', packages: 'Packages', searchPackages: 'Search packages…', name: 'Name', version: 'Version', identifier: 'Identifier', scanHistory: 'Scan history', dateUtc: 'Date (UTC)', added: 'New', changed: 'Changed', removed: 'Removed', securityEyebrow: 'SECURITY', vulnerabilitySubtitle: 'Findings grouped by package.', analyze: 'Analyze', searchFindings: 'Search package or CVE…', loading: 'Loading', updated: 'Updated', error: 'Error', loadPackages: 'Loading installed packages…', noPackages: 'No packages found.', packageCount: n => `${n.toLocaleString('en')} packages`, noHistory: 'No saved scans yet.', noReport: 'Run an analysis to query OSV, NVD, and CISA KEV.', loadingReport: 'Loading saved analysis…', noFindings: 'No findings to show.', resultCount: n => `${n.toLocaleString('en')} findings`, finding: 'finding', findings: 'findings', exploited: 'Exploited', notExploited: 'No known exploitation', noVersion: 'Unknown version', source: 'Source', openLink: 'Open advisory in browser', page: 'Page', noSeverity: 'No severity', lastQuery: 'Checked', analyzing: 'Analyzing', querySources: 'Querying OSV, NVD, and CISA KEV', historyCount: 'Last 30', footer: 'Local inventory', ipcError: 'Tauri IPC bridge is not available.'
  },
};

const extraText = {
  es: {
    evaluatePackagePlan: 'Evaluar actualización del paquete', evaluatingPackagePlan: 'Consultando avisos y simulando una actualización…',
    installedVersion: 'Instalada', candidateVersion: 'Candidata', noNewerCandidate: 'No hay una versión más nueva disponible',
    covered: 'La candidata cubre el aviso', alreadyFixed: 'Ya corregido en la versión instalada', unresolved: 'Sin solución confirmada',
    applyPackageUpgrade: 'Actualizar este paquete', confirmPackageUpgrade: 'Se pedirá autorización del sistema para actualizar este paquete.',
    cleanupTitle: 'Limpieza de paquetes', cleanupBody: 'Lista los paquetes que apt propone retirar como dependencias automáticas no necesarias.',
    evaluateCleanup: 'Revisar limpieza', evaluatingCleanup: 'Simulando apt autoremove…', applyCleanup: 'Retirar paquetes propuestos por apt',
    confirmCleanup: 'Se solicitará autorización del sistema para retirar los paquetes mostrados. Revisa la simulación antes de continuar.',
    cleanupNoPackages: 'apt no propone paquetes automáticos para retirar.', cleanupResult: 'Resultado de la limpieza', cleanupFailed: 'La limpieza no terminó correctamente.',
  },
  en: {
    evaluatePackagePlan: 'Evaluate package update', evaluatingPackagePlan: 'Checking advisories and simulating one update…',
    installedVersion: 'Installed', candidateVersion: 'Candidate', noNewerCandidate: 'No newer version is available',
    covered: 'Candidate covers this advisory', alreadyFixed: 'Already fixed in the installed version', unresolved: 'No confirmed fix',
    applyPackageUpgrade: 'Update this package', confirmPackageUpgrade: 'System authorization will be requested to update this package.',
    cleanupTitle: 'Package cleanup', cleanupBody: 'Lists packages apt proposes to remove as automatically installed dependencies that are no longer needed.',
    evaluateCleanup: 'Review cleanup', evaluatingCleanup: 'Simulating apt autoremove…', applyCleanup: 'Remove packages proposed by apt',
    confirmCleanup: 'System authorization will be requested to remove the listed packages. Review the simulation before continuing.',
    cleanupNoPackages: 'apt does not propose any automatically removable packages.', cleanupResult: 'Cleanup result', cleanupFailed: 'Cleanup did not finish successfully.',
  },
};

const severityName = value => String(value || '').toLocaleLowerCase();
const severityRank = value => ({ critical: 0, high: 1, moderate: 2, medium: 2, low: 3 })[severityName(value)] ?? 4;
const cveNumber = finding => finding.aliases.find(alias => /^CVE-\d{4}-\d+$/i.test(alias)) || finding.vulnerability_id;
const cveOrder = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });

export const view = {
  el: id => document.getElementById(id),
  t: key => text[model.preferences.language][key] ?? extraText[model.preferences.language][key] ?? key,

  renderPlatform() {
    const info = model.platformInfo;
    if (!info) return;
    this.el('system-label').textContent = info.label;
    this.el('inventory-source').textContent = info.inventorySource;
    this.el('nav-remediation').hidden = !info.packageUpdates;
    this.el('nav-security-updates').hidden = !info.packageUpdates;
    this.el('nav-cleanup').hidden = !info.cleanup;
    if (!info.packageUpdates && ['remediation', 'security-updates'].includes(model.activeTab)) {
      model.activeTab = 'inventory';
    }
    if (!info.cleanup && model.activeTab === 'cleanup') model.activeTab = 'inventory';
    this.renderNavigation();
  },

  severitySummary(items) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
    for (const item of items) {
      const severity = severityName(item.severity);
      if (severity === 'critical') counts.critical += 1;
      else if (severity === 'high') counts.high += 1;
      else if (severity === 'medium' || severity === 'moderate') counts.medium += 1;
      else if (severity === 'low') counts.low += 1;
      else counts.unknown += 1;
    }
    const summary = document.createElement('div');
    summary.className = 'remediation-severity-summary';
    for (const [key, total] of Object.entries(counts)) {
      const badge = document.createElement('span');
      badge.className = `remediation-severity remediation-severity-${key}`;
      badge.textContent = `${this.t(`severity${key[0].toUpperCase()}${key.slice(1)}`)} ${total}`;
      summary.append(badge);
    }
    return summary;
  },

  applyPreferences() {
    document.documentElement.dataset.theme = model.preferences.theme;
    document.documentElement.lang = model.preferences.language;
    for (const element of document.querySelectorAll('[data-i18n]')) {
      element.textContent = this.t(element.dataset.i18n);
    }
    for (const element of document.querySelectorAll('[data-i18n-placeholder]')) {
      element.placeholder = this.t(element.dataset.i18nPlaceholder);
    }
    this.el('theme-select').value = model.preferences.theme;
    this.el('language-select').value = model.preferences.language;
  },

  render() {
    this.applyPreferences();
    this.renderNavigation();
    this.renderInventory();
    this.renderHistory();
    this.renderVulnerabilities();
    this.renderRemediation();
    this.renderSecurityUpdates();
  },

  renderNavigation() {
    if (model.platformInfo) {
      this.el('nav-remediation').hidden = !model.platformInfo.packageUpdates;
      this.el('nav-security-updates').hidden = !model.platformInfo.packageUpdates;
      this.el('nav-cleanup').hidden = !model.platformInfo.cleanup;
    }
    const vulnerabilityTab = model.activeTab === 'vulnerabilities';
    const remediationTab = model.activeTab === 'remediation';
    const securityUpdatesTab = model.activeTab === 'security-updates';
    const cleanupTab = model.activeTab === 'cleanup';
    const settingsTab = model.activeTab === 'settings';
    this.el('inventory-page').hidden = vulnerabilityTab || remediationTab || securityUpdatesTab || cleanupTab || settingsTab;
    this.el('vulnerabilities-page').hidden = !vulnerabilityTab;
    this.el('remediation-page').hidden = !remediationTab;
    this.el('security-updates-page').hidden = !securityUpdatesTab;
    this.el('cleanup-page').hidden = !cleanupTab;
    this.el('settings-page').hidden = !settingsTab;
    this.el('nav-inventory').classList.toggle('active', !vulnerabilityTab && !remediationTab && !securityUpdatesTab && !cleanupTab && !settingsTab);
    this.el('nav-vulnerabilities').classList.toggle('active', vulnerabilityTab);
    this.el('vulnerabilities-count').textContent = (model.report?.total_findings ?? model.report?.matching_findings ?? 0).toLocaleString(model.preferences.language);
    this.el('nav-remediation').classList.toggle('active', remediationTab);
    this.el('nav-security-updates').classList.toggle('active', securityUpdatesTab);
    this.el('nav-cleanup').classList.toggle('active', cleanupTab);
    this.el('nav-settings').classList.toggle('active', settingsTab);
    this.el('breadcrumb').textContent = this.t(settingsTab ? 'settings' : cleanupTab ? 'cleanup' : securityUpdatesTab ? 'securityUpdates' : remediationTab ? 'remediation' : vulnerabilityTab ? 'vulnerabilities' : 'inventory');
    this.renderRemediation();
    this.renderSecurityUpdates();
  },

  renderSecurityUpdates() {
    const list = this.el('security-update-list');
    if (!list) return;
    list.replaceChildren();
    const plans = model.securityUpdatePlans || [];
    const eligible = plans.filter(item => item.plan?.can_apply).length;
    this.el('security-vulnerable-total').textContent = String(plans.length);
    this.el('security-eligible-total').textContent = String(eligible);
    this.el('security-updated-total').textContent = String(plans.filter(item => item.status === 'updated').length);
    const pageSize = 10;
    const pages = Math.max(1, Math.ceil(plans.length / pageSize));
    model.securityUpdatePage = Math.min(Math.max(1, model.securityUpdatePage), pages);
    const start = (model.securityUpdatePage - 1) * pageSize;
    for (const item of plans.slice(start, start + pageSize)) {
      const row = document.createElement('article');
      row.className = 'surface remediation-package-row';
      const identity = document.createElement('div'); identity.className = 'remediation-package-identity';
      const name = document.createElement('strong'); name.textContent = item.name;
      const version = document.createElement('small'); version.textContent = `${item.installedVersion}${item.plan?.candidate_version ? ` → ${item.plan.candidate_version}` : ''}`;
      identity.append(name, version);
      const count = document.createElement('span'); count.className = 'remediation-package-total-findings'; count.textContent = this.t('securityVulnerabilitiesCount')(item.findingCount ?? item.findings.length);
      const state = document.createElement('span'); state.className = item.status === 'updated' ? 'remediation-success' : item.status === 'error' ? 'remediation-error' : item.plan?.can_apply ? 'remediation-success' : 'muted';
      state.textContent = item.status === 'updated' ? `${this.t('securityUpdatedTo')(item.plan?.candidate_version || '')}${item.remainingFindings ? ` · ${this.t('securityStillVulnerable')(item.remainingFindings)}` : ''}${item.verificationError ? ` · ${this.t('securityVerificationError')(item.verificationError)}` : ''}` : item.status === 'error' ? this.t('securityFailed')(item.error || '') : item.plan?.can_apply ? this.t('securityEligible') : (item.plan?.reason || this.t('securityUnavailable'));
      row.append(identity, count, state);
      list.append(row);
    }
    this.el('security-update-pagination').hidden = pages <= 1;
    this.el('security-update-page-label').textContent = `${this.t('page')} ${model.securityUpdatePage} / ${pages}`;
    this.el('security-update-prev').disabled = model.securityUpdatePage <= 1;
    this.el('security-update-next').disabled = model.securityUpdatePage >= pages;
    const progress = this.el('security-update-progress');
    progress.hidden = !model.securityUpdateRunning;
    progress.querySelector('.remediation-progress-spinner').hidden = !model.securityUpdateRunning;
    this.el('security-update-progress-title').textContent = model.securityUpdateStage === 'scan' ? this.t('securityScanStarting') : model.securityUpdateStage === 'preview' ? this.t('securityPreparingBatch') : model.securityUpdateStage === 'refresh' ? this.t('securityRefreshingData') : model.securityUpdatePackage ? (model.securityUpdateStage === 'update' ? this.t('securityUpdatingPackage') : model.securityUpdateStage === 'verify' ? this.t('securityVerifyingPackage') : this.t('securityPlanProgress'))(model.securityUpdatePackage, model.securityUpdateIndex, model.securityUpdateTotal) : '';
    this.el('security-update-progress-detail').textContent = model.securityUpdateStage === 'update' ? this.t('securityApplyDetail') : model.securityUpdateStage === 'verify' ? this.t('remediationScanRunning') : model.securityUpdateStage === 'refresh' ? this.t('querySources') : this.t('securityPlanDetail');
    const notice = this.el('security-update-notice');
    notice.hidden = !model.securityUpdateNotice && !model.securityUpdateError;
    notice.className = `surface remediation-result-notice ${model.securityUpdateError ? 'error' : model.securityUpdateNotice ? 'success' : ''}`;
    notice.textContent = model.securityUpdateError || model.securityUpdateNotice || '';
    this.el('security-update-empty').textContent = !plans.length && !model.securityUpdateRunning ? (model.report ? this.t('securityNoFindings') : this.t('securityNoAnalysis')) : '';
    const button = this.el('run-security-updates');
    button.disabled = model.securityUpdateRunning;
    button.textContent = model.securityUpdateRunning
      ? model.securityUpdateStage === 'preview' ? this.t('securityPreparingBatch')
        : model.securityUpdateStage === 'refresh' ? this.t('securityRefreshingData')
        : model.securityUpdatePackage
          ? (model.securityUpdateStage === 'update' ? this.t('securityUpdatingPackage') : model.securityUpdateStage === 'verify' ? this.t('securityVerifyingPackage') : this.t('securityEvaluatingPackage'))(model.securityUpdatePackage, model.securityUpdateIndex, model.securityUpdateTotal)
        : this.t('securityAnalyzing')
      : (model.securityUpdateCheckpointAt && Date.now() - model.securityUpdateCheckpointAt < 3600000 ? this.t('continueSecurityUpdates') : this.t('analyzeAndUpdate'));
  },

  renderInventory() {
    const packages = model.visiblePackages;
    this.el('total').textContent = model.packages.length.toLocaleString(model.preferences.language);
    this.el('state').textContent = model.error ? this.t('error') : model.loading ? (model.loadingPhase || this.t('loading')) : this.t('updated');
    this.el('time').textContent = model.error || `${this.t('lastQuery')} · ${new Date().toLocaleTimeString(model.preferences.language, { hour: '2-digit', minute: '2-digit' })}`;
    this.el('count').textContent = this.t('packageCount')(packages.length);
    this.el('empty').textContent = model.error || (packages.length ? '' : model.loading ? this.t('loadPackages') : this.t('noPackages'));
    const pageSize = 50;
    const pageCount = Math.max(1, Math.ceil(packages.length / pageSize));
    model.inventoryPage = Math.min(Math.max(1, model.inventoryPage), pageCount);
    const start = (model.inventoryPage - 1) * pageSize;
    const rows = this.el('rows');
    rows.replaceChildren();
    for (const item of packages.slice(start, start + pageSize)) {
      const row = document.createElement('tr');
      for (const value of [item.name, item.version, item.id]) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      }
      rows.append(row);
    }
    this.el('inventory-pagination').hidden = pageCount <= 1;
    this.el('inventory-page-label').textContent = `${this.t('page')} ${model.inventoryPage} / ${pageCount}`;
    this.el('inventory-prev').disabled = model.inventoryPage <= 1;
    this.el('inventory-next').disabled = model.inventoryPage >= pageCount;
  },

  renderHistory() {
    const rows = this.el('history-rows');
    rows.replaceChildren();
    const pageSize = 10;
    const pageCount = Math.max(1, Math.ceil(model.scans.length / pageSize));
    model.historyPage = Math.min(Math.max(1, model.historyPage), pageCount);
    const start = (model.historyPage - 1) * pageSize;
    for (const scan of model.scans.slice(start, start + pageSize)) {
      const row = document.createElement('tr');
      const date = new Date(scan.scanned_at * 1000).toISOString().replace('T', ' ').slice(0, 19);
      for (const value of [`#${scan.id}`, date, scan.package_count, scan.added_count, scan.changed_count, scan.removed_count]) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      }
      rows.append(row);
    }
    this.el('history-empty').textContent = model.scans.length ? '' : this.t('noHistory');
    this.el('history-count').textContent = this.t('historyCount');
    this.el('history-prev').disabled = model.historyPage <= 1;
    this.el('history-next').disabled = model.historyPage >= pageCount;
    this.el('history-page-label').textContent = `${this.t('page')} ${model.historyPage} / ${pageCount}`;
    this.el('history-prev').parentElement.hidden = pageCount <= 1;
  },

  renderAnalysisProgress() {
    this.el('analysis-state').textContent = `${this.t('querySources')} · ${model.analysisSeconds}s`;
    if (model.bulkRemediationStage === 'verify') {
      this.el('remediation-progress-detail').textContent = this.t('remediationScanRunning');
    }
  },

  renderVulnerabilities() {
    const report = model.report;
    const findings = report?.findings ?? [];
    const groups = new Map();
    for (const finding of findings) {
      if (!groups.has(finding.package_id)) groups.set(finding.package_id, []);
      groups.get(finding.package_id).push(finding);
    }
    const container = this.el('finding-groups');
    const openPackages = new Set([...container.querySelectorAll('.package-group[open]')].map(group => group.dataset.packageId));
    container.replaceChildren();
    const orderedGroups = [...groups].sort(([idA, findingsA], [idB, findingsB]) => {
      const distribution = items => [0, 1, 2, 3, 4].map(rank => items.filter(item => severityRank(item.severity) === rank).length);
      const countsA = distribution(findingsA);
      const countsB = distribution(findingsB);
      for (let rank = 0; rank < countsA.length; rank += 1) {
        if (countsA[rank] !== countsB[rank]) return countsB[rank] - countsA[rank];
      }
      return idA.localeCompare(idB);
    });
    for (const [packageId, packageFindings] of orderedGroups) {
      packageFindings.sort((a, b) =>
        severityRank(a.severity) - severityRank(b.severity)
        || cveOrder.compare(cveNumber(a), cveNumber(b))
        || a.vulnerability_id.localeCompare(b.vulnerability_id)
      );
      const group = document.createElement('details');
      group.className = 'package-group vulnerability-package-group';
      group.dataset.packageId = packageId;
      group.open = openPackages.has(packageId);
      const summary = document.createElement('summary');
      summary.className = 'remediation-package-row vulnerability-package-summary';
      const identity = document.createElement('span');
      identity.className = 'package-name';
      const packageInfo = model.packages.find(item => item.id === packageId);
      const name = document.createElement('strong');
      name.textContent = packageInfo?.name || packageId;
      const version = document.createElement('small');
      version.textContent = packageInfo?.version || this.t('noVersion');
      identity.append(name, version);
      const count = document.createElement('span');
      count.className = 'remediation-package-total-findings';
      count.textContent = `${packageFindings.length} ${packageFindings.length === 1 ? this.t('finding') : this.t('findings')}`;
      const addAll = document.createElement('button');
      addAll.type = 'button';
      addAll.className = 'button secondary package-add-all';
      const isQueued = model.remediationItems.some(item => item.package_id === packageId);
      const isAdding = !!model.packagesAdding[packageId];
      const isRemoving = !!model.packagesRemoving[packageId];
      addAll.textContent = isAdding ? this.t('addingFindings') : isRemoving ? this.t('removingPackage') : isQueued ? this.t('removeFromRemediation') : this.t('addPackageFindings');
      addAll.disabled = isAdding || isRemoving;
      addAll.addEventListener('click', event => {
        event.preventDefault();
        event.stopPropagation();
        if (isQueued) window.__SBULN_CONTROLLER__?.removeRemediationPackage(packageId);
        else window.__SBULN_CONTROLLER__?.addPackageFindings(packageId);
      });
      summary.append(identity, count, this.severitySummary(packageFindings), addAll);
      group.append(summary);
      const cards = document.createElement('div');
      cards.className = 'finding-grid';
      for (const finding of packageFindings) cards.append(this.findingCard(finding));
      group.append(cards);
      container.append(group);
    }

    const sourceList = this.el('sources');
    sourceList.replaceChildren();
    for (const source of report?.sources ?? []) {
      const chip = document.createElement('span');
      chip.className = source.ok ? 'source-ok' : 'source-error';
      chip.textContent = `${source.source} · ${source.message}`;
      sourceList.append(chip);
    }
    const total = report?.matching_findings ?? report?.total_findings ?? 0;
    const counts = report?.severity_counts;
    for (const [id, value] of [['metric-critical', counts?.critical], ['metric-high', counts?.high], ['metric-medium', counts?.medium], ['metric-low', counts?.low], ['metric-exploited', counts?.exploited]]) {
      this.el(id).textContent = value == null ? '—' : value.toLocaleString(model.preferences.language);
    }
    this.el('findings-count').textContent = report ? this.t('resultCount')(total) : '';
    this.el('vulnerabilities-count').textContent = (report?.total_findings ?? 0).toLocaleString(model.preferences.language);
    this.el('finding-empty').textContent = model.analysisError || (!report ? (model.vulnerabilityLoading ? this.t('loadingReport') : this.t('noReport')) : total === 0 ? this.t('noFindings') : '');
    this.el('analysis-state').textContent = model.analyzing ? `${this.t('querySources')} · ${model.analysisSeconds}s` : report ? `${report.total_findings.toLocaleString(model.preferences.language)} · ${new Date(report.scanned_at * 1000).toLocaleString(model.preferences.language)}` : this.t('noReport');
    this.el('analysis-freshness').textContent = report ? `Datos consultados: ${new Date(report.scanned_at * 1000).toLocaleString(model.preferences.language)}` : 'Sin datos de análisis';
    this.el('analyze').textContent = model.analyzing ? this.t('analyzing') : this.t('analyze');
    this.el('analyze').disabled = model.analyzing;
    const pages = Math.max(1, Math.ceil((report?.matching_findings ?? 0) / (report?.page_size ?? 50)));
    this.el('findings-page-label').textContent = report ? `${this.t('page')} ${report.page} / ${pages}` : '—';
    this.el('findings-prev').disabled = model.vulnerabilityLoading || !report || report.page <= 1;
    this.el('findings-next').disabled = model.vulnerabilityLoading || !report || report.page >= pages;
  },

  renderRemediation() {
    const container = this.el('remediation-list');
    if (!container) return;
    container.replaceChildren();
    const packages = new Map();
    for (const item of model.remediationItems) {
      if (!packages.has(item.package_id)) packages.set(item.package_id, []);
      packages.get(item.package_id).push(item);
    }
    this.el('remediation-count').textContent = String(packages.size);
    const orderedPackages = [...packages].sort(([idA], [idB]) => {
      const nameA = model.packages.find(pkg => pkg.id === idA)?.name || idA;
      const nameB = model.packages.find(pkg => pkg.id === idB)?.name || idB;
      return nameA.localeCompare(nameB);
    });
    const pageSize = 10;
    const pageCount = Math.max(1, Math.ceil(orderedPackages.length / pageSize));
    model.remediationPage = Math.min(Math.max(1, model.remediationPage), pageCount);
    const start = (model.remediationPage - 1) * pageSize;
    for (const [packageId, items] of orderedPackages.slice(start, start + pageSize)) {
      const pkg = model.packages.find(candidate => candidate.id === packageId);
      const row = document.createElement('article');
      row.className = 'surface remediation-package-row';
      const identity = document.createElement('div');
      identity.className = 'remediation-package-identity';
      const name = document.createElement('strong');
      name.textContent = pkg?.name || packageId;
      const version = document.createElement('small');
      version.textContent = pkg?.version || this.t('noVersion');
      identity.append(name, version);
      const count = document.createElement('span');
      count.className = 'remediation-package-total-findings';
      count.textContent = `${items.length} ${items.length === 1 ? this.t('finding') : this.t('findings')}`;
      const severitySummary = this.severitySummary(items);
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'button secondary remediation-remove-package';
      remove.textContent = this.t('removePackageFromQueue');
      remove.disabled = !!model.bulkRemediation;
      remove.addEventListener('click', () => window.__SBULN_CONTROLLER__?.removeRemediationPackage(packageId));
      row.append(identity, count, severitySummary, remove);
      const packageError = model.remediationErrors?.[packageId]
        || items.find(item => item.remediationError)?.remediationError
        || (!model.remediationPlans[packageId]?.can_apply ? model.remediationPlans[packageId]?.reason : null);
      if (packageError) {
        const error = document.createElement('p');
        error.className = 'remediation-package-error';
        error.textContent = `${this.t('error')}: ${packageError}`;
        row.append(error);
      }
      container.append(row);
    }
    this.el('remediation-pagination').hidden = pageCount <= 1;
    this.el('remediation-page-label').textContent = `${this.t('page')} ${model.remediationPage} / ${pageCount}`;
    this.el('remediation-prev').disabled = model.remediationPage <= 1;
    this.el('remediation-next').disabled = model.remediationPage >= pageCount;
    this.el('remediation-empty').textContent = model.remediationItems.length ? '' : this.t('remediationEmpty');
    this.el('remediation-package-total').textContent = String(packages.size);
    this.el('remediation-finding-total').textContent = String(model.remediationItems.length);
    this.el('remediation-ready-total').textContent = String([...packages.keys()].filter(packageId => model.remediationPlans[packageId]?.can_apply).length);
    const resultNotice = this.el('remediation-result-notice');
    resultNotice.hidden = !model.remediationNotice;
    resultNotice.className = `surface remediation-result-notice ${model.remediationNotice?.type || ''}`;
    resultNotice.textContent = model.remediationNotice?.text || '';
    this.el('clear-remediation').disabled = model.remediationItems.length === 0 || !!model.bulkRemediation;
    this.el('resolve-remediation').disabled = model.remediationItems.length === 0 || !!model.bulkRemediation;
    this.el('resolve-remediation').textContent = model.bulkRemediation
      ? model.bulkRemediationStage === 'update'
        ? this.t('updatingSelected')
        : model.bulkRemediationStage === 'verify'
          ? this.t('verifyingRemediation')
          : this.t('resolvingSelected')
      : this.t('resolveSelected');
    const progress = this.el('remediation-progress');
    const progressTitle = this.el('remediation-progress-title');
    const progressDetail = this.el('remediation-progress-detail');
    const currentPackage = model.packages.find(pkg => pkg.id === model.bulkRemediationPackage);
    const currentName = currentPackage?.name || model.bulkRemediationPackage || '';
    const hasProgress = !!model.bulkRemediation || !!model.bulkRemediationError;
    progress.hidden = !hasProgress;
    progress.classList.toggle('has-error', !!model.bulkRemediationError && !model.bulkRemediation);
    progress.querySelector('.remediation-progress-spinner').hidden = !model.bulkRemediation;
    if (model.bulkRemediationError) {
      progressTitle.textContent = this.t('error');
      progressDetail.textContent = model.bulkRemediationError;
    } else if (model.bulkRemediationStage === 'update') {
      progressTitle.textContent = this.t('remediationUpdatingPackage')(currentName, model.bulkRemediationIndex, model.bulkRemediationTotal);
      progressDetail.textContent = this.t('remediationUpdateRunning');
    } else if (model.bulkRemediationStage === 'verify') {
      progressTitle.textContent = this.t('remediationVerifyingPackage')(currentName, model.bulkRemediationIndex, model.bulkRemediationTotal);
      progressDetail.textContent = this.t('remediationScanRunning');
    } else if (model.bulkRemediation && currentName) {
      progressTitle.textContent = this.t('remediationPlanningPackage')(currentName, model.bulkRemediationIndex, model.bulkRemediationTotal);
      const currentFindingCount = model.remediationItems.filter(item => item.package_id === model.bulkRemediationPackage).length;
      progressDetail.textContent = this.t('remediationPlanChecking')(currentFindingCount);
    } else {
      progressTitle.textContent = this.t('resolvingSelected');
      progressDetail.textContent = '';
    }

    const history = this.el('remediation-history-list');
    history.replaceChildren();
    const packageHistory = new Map();
    for (const action of model.remediationHistory) {
      if (!packageHistory.has(action.package_name)) packageHistory.set(action.package_name, []);
      packageHistory.get(action.package_name).push(action);
    }
    const orderedHistory = [...packageHistory].sort(([, a], [, b]) => (b[0]?.created_at || 0) - (a[0]?.created_at || 0));
    const historyPageSize = 10;
    const historyPages = Math.max(1, Math.ceil(orderedHistory.length / historyPageSize));
    model.remediationHistoryPage = Math.min(Math.max(1, model.remediationHistoryPage), historyPages);
    const historyStart = (model.remediationHistoryPage - 1) * historyPageSize;
    for (const [packageName, actions] of orderedHistory.slice(historyStart, historyStart + historyPageSize)) {
      const row = document.createElement('article'); row.className = 'remediation-history-row';
      const summary = document.createElement('div');
      const name = document.createElement('strong'); name.textContent = packageName;
      const successes = actions.filter(action => action.success).length;
      const failures = actions.length - successes;
      const detail = document.createElement('small'); detail.textContent = `${this.t('packageHistorySummary')(actions.length, successes, failures)} · ${new Date(actions[0].created_at * 1000).toLocaleString(model.preferences.language)}`;
      summary.append(name, detail);
      const state = document.createElement('span'); state.className = failures ? 'remediation-error' : 'remediation-success'; state.textContent = failures ? this.t('actionFailed') : this.t('actionSucceeded');
      const output = document.createElement('details'); const outputSummary = document.createElement('summary'); outputSummary.textContent = this.t('showOutput'); const pre = document.createElement('pre'); pre.className = 'remediation-output'; pre.textContent = actions[0].output || this.t('noCommandOutput'); output.append(outputSummary, pre);
      row.append(summary, state, output); history.append(row);
    }
    this.el('remediation-history-empty').hidden = model.remediationHistory.length > 0;
    this.el('remediation-history-page-label').textContent = `${this.t('page')} ${model.remediationHistoryPage} / ${historyPages}`;
    this.el('remediation-history-prev').disabled = model.remediationHistoryPage <= 1;
    this.el('remediation-history-next').disabled = model.remediationHistoryPage >= historyPages;
    this.el('remediation-history-prev').parentElement.hidden = historyPages <= 1;
    this.renderCleanup();
  },

  renderCleanup() {
    const result = this.el('cleanup-result');
    if (!result) return;
    result.replaceChildren();
    const packageList = this.el('cleanup-package-list');
    packageList.replaceChildren();
    const evaluate = this.el('evaluate-cleanup');
    const apply = this.el('apply-cleanup');
    const cleanupCount = this.el('cleanup-count');
    evaluate.disabled = model.cleanupLoading || model.cleanupApplying;
    evaluate.textContent = model.cleanupLoading ? this.t('evaluatingCleanup') : this.t('evaluateCleanup');
    apply.disabled = !model.cleanupPlan?.can_apply || model.cleanupApplying;
    apply.textContent = model.cleanupApplying ? this.t('applyingUpgrade') : this.t('applyCleanup');
    cleanupCount.textContent = model.cleanupPlan ? this.t('cleanupCount')(model.cleanupPlan.packages.length) : '—';
    if (model.cleanupResult?.error) {
      const error = document.createElement('p');
      error.className = 'remediation-error';
      error.textContent = model.cleanupResult.error;
      result.append(error);
    }
    if (model.cleanupResult && !model.cleanupResult.error) {
      const heading = document.createElement('p');
      heading.className = model.cleanupResult.success ? 'remediation-success' : 'remediation-error';
      heading.textContent = model.cleanupResult.success ? this.t('actionSucceeded') : this.t('cleanupFailed');
      const output = document.createElement('pre');
      output.className = 'remediation-output';
      output.textContent = model.cleanupResult.output || this.t('noCommandOutput');
      result.append(heading, output);
    }
    const pagination = this.el('cleanup-pagination');
    const packageCount = model.cleanupPlan?.packages.length || 0;
    const pageSize = 20;
    const pageCount = Math.max(1, Math.ceil(packageCount / pageSize));
    model.cleanupPage = Math.min(Math.max(1, model.cleanupPage), pageCount);
    pagination.hidden = !model.cleanupPlan || pageCount <= 1;
    this.el('cleanup-page-label').textContent = `${this.t('page')} ${model.cleanupPage} / ${pageCount}`;
    this.el('cleanup-prev').disabled = model.cleanupPage <= 1;
    this.el('cleanup-next').disabled = model.cleanupPage >= pageCount;
    if (!model.cleanupPlan) return;
    const start = (model.cleanupPage - 1) * pageSize;
    for (const packageName of model.cleanupPlan.packages.slice(start, start + pageSize)) {
      const item = document.createElement('article');
      item.className = 'surface remediation-package-row cleanup-package-row';
      const identity = document.createElement('div');
      identity.className = 'remediation-package-identity';
      const name = document.createElement('strong');
      name.textContent = packageName;
      identity.append(name);
      const status = document.createElement('span');
      status.className = 'cleanup-proposal-status';
      status.textContent = this.t('cleanupProposed');
      item.append(identity, status);
      packageList.append(item);
    }
    if (!packageCount) {
      const count = document.createElement('p');
      count.className = 'muted';
      count.textContent = model.cleanupPlan.reason || this.t('cleanupNoPackages');
      result.append(count);
    }
    const simulation = document.createElement('pre');
    simulation.className = 'remediation-output';
    simulation.textContent = model.cleanupPlan.simulation || this.t('noCommandOutput');
    result.append(simulation);
    if (model.cleanupPlan.reason && model.cleanupPlan.packages.length) {
      const reason = document.createElement('p');
      reason.className = 'remediation-error';
      reason.textContent = model.cleanupPlan.reason;
      result.append(reason);
    }
  },

  findingCard(finding) {
    const severity = severityName(finding.severity) || 'unknown';
    const card = document.createElement('article');
    card.className = `finding-card sev-${severity}`;
    const top = document.createElement('div');
    top.className = 'finding-top';
    const id = document.createElement('strong');
    id.textContent = finding.aliases.find(alias => alias.startsWith('CVE-')) || finding.vulnerability_id;
    const badge = document.createElement('span');
    badge.className = 'severity';
    badge.textContent = finding.severity || this.t('noSeverity');
    top.append(id, badge);
    const description = document.createElement('p');
    description.className = 'finding-summary';
    description.textContent = finding.summary || '';
    const meta = document.createElement('div');
    meta.className = 'finding-meta';
    const score = finding.cvss_score == null ? '' : `CVSS ${finding.cvss_score}`;
    const exploited = finding.known_exploited ? `${this.t('exploited')}${finding.kev_date_added ? ` · ${finding.kev_date_added}` : ''}` : this.t('notExploited');
    meta.append(document.createTextNode(`${score}${score ? ' · ' : ''}${exploited}`));
    if (finding.source === 'OSV') {
      const open = document.createElement('button');
      open.type = 'button';
      open.className = 'open-advisory';
      open.textContent = '↗';
      open.title = this.t('openLink');
      open.setAttribute('aria-label', this.t('openLink'));
      open.addEventListener('click', async () => {
        open.disabled = true;
        try {
          await window.__TAURI__.core.invoke('open_osv_vulnerability', { vulnerabilityId: finding.vulnerability_id });
        } catch (error) {
          open.title = error instanceof Error ? error.message : String(error);
          open.setAttribute('aria-label', open.title);
          console.error('No se pudo abrir el aviso OSV:', error);
        } finally {
          open.disabled = false;
        }
      });
      meta.append(open);
    }
    card.append(top, description, meta);
    return card;
  },
};
