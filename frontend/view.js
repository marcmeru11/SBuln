import { model } from './model.js';

const text = {
  es: {
      inventory: 'Inventario', vulnerabilities: 'Vulnerabilidades', remediation: 'Remediación', addPackageFindings: 'Añadir todos los CVE de este paquete', addingFindings: 'Añadiendo CVE…', addingFinding: 'Añadiendo…', addedTick: '✓ Añadido', removedTick: '✓ Quitado', resolveSelected: 'Resolver seleccionados', resolvingSelected: 'Preparando reparaciones…', noEligiblePlans: 'No hay planes con evidencia suficiente para aplicar.', bulkConfirm: 'Se aplicarán secuencialmente los planes elegibles. PolicyKit podrá pedir autorización para cada paquete. Confirmar', remediationEyebrow: 'RESOLUCIÓN', remediationSubtitle: 'Prepara y revisa vulnerabilidades seleccionadas.', remediationPreviewTitle: 'Planes revisables con evidencia', remediationPreviewBody: 'SBuln consulta la versión corregida en OSV y simula apt. Solo los planes con evidencia suficiente se pueden aplicar. Cada cambio requiere aprobación del sistema.', addToRemediation: 'Añadir a remediación', removeFromRemediation: 'Quitar', clearQueue: 'Vaciar lista', remediationEmpty: 'Añade vulnerabilidades desde la pestaña Vulnerabilidades para preparar su revisión.', remediationSource: 'Hallazgo de análisis', remediationStatus: 'Pendiente de evaluación de solución', remediationSafety: 'No se ha aplicado ningún cambio.', evaluatePlan: 'Evaluar solución y simular apt', evaluatingPlan: 'Consultando avisos y simulando apt…', confidence: 'Confianza', evidence: 'Evidencia', plannedCommand: 'Comando que se solicitará', commandUnavailable: 'No hay una candidata segura; no se puede formar un comando.', aptPreview: 'Vista previa de apt (simulación, sin cambios)', applyUpgrade: 'Aplicar actualización con autorización del sistema', applyingUpgrade: 'Aplicando actualización…', remediationApplied: 'Actualización completada; reanalizando vulnerabilidades…', remediationFailed: 'La actualización no terminó correctamente.', verificationResolved: 'hallazgo resuelto según OSV', verificationStillPresent: 'el hallazgo sigue presente', verificationUnknown: 'no se pudo verificar con OSV', remediationHistory: 'Historial reciente', noRemediationHistory: 'Aún no se han aplicado actualizaciones desde SBuln.', fixedVersion: 'Versión corregida', actionSucceeded: 'Completada', actionFailed: 'Fallida', showOutput: 'Ver salida', historySaveFailed: 'No se pudo guardar el resultado', noCommandOutput: 'Sin salida del gestor de paquetes.', remediationError: 'No se pudo preparar la remediación', settings: 'Ajustes', settingsSubtitle: 'Personaliza la apariencia y el idioma.', appearanceHint: 'Elige el tema de la aplicación.', languageHint: 'Elige el idioma de la aplicación.', localReadOnly: 'Local · acciones aprobadas', preferences: 'Preferencias', appearance: 'Apariencia', light: 'Claro', dark: 'Oscuro', languageLabel: 'Idioma', inventoryEyebrow: 'SISTEMA', inventorySubtitle: 'Software instalado en este equipo.', refresh: 'Actualizar', installedPackages: 'PAQUETES INSTALADOS', scanState: 'ESTADO', packages: 'Paquetes', searchPackages: 'Buscar paquetes…', name: 'Nombre', version: 'Versión', identifier: 'Identificador', scanHistory: 'Historial de escaneos', dateUtc: 'Fecha (UTC)', added: 'Nuevos', changed: 'Cambios', removed: 'Quitados', securityEyebrow: 'SEGURIDAD', vulnerabilitySubtitle: 'Hallazgos agrupados por paquete.', analyze: 'Analizar', searchFindings: 'Buscar paquete o CVE…', loading: 'Cargando', updated: 'Actualizado', error: 'Error', loadPackages: 'Cargando paquetes instalados…', noPackages: 'No se encontraron paquetes.', packageCount: n => `${n.toLocaleString('es')} paquetes`, noHistory: 'Todavía no hay escaneos guardados.', noReport: 'Ejecuta un análisis para consultar OSV, NVD y CISA KEV.', loadingReport: 'Cargando análisis guardado…', noFindings: 'No hay hallazgos para mostrar.', resultCount: n => `${n.toLocaleString('es')} hallazgos`, finding: 'hallazgo', findings: 'hallazgos', exploited: 'Explotada', notExploited: 'Sin explotación conocida', noVersion: 'Versión desconocida', source: 'Fuente', openLink: 'Abrir aviso en el navegador', page: 'Página', noSeverity: 'Sin severidad', lastQuery: 'Consulta', analyzing: 'Analizando', querySources: 'Consultando OSV, NVD y CISA KEV', historyCount: 'Últimos 30', footer: 'Inventario local', ipcError: 'El puente IPC de Tauri no está disponible.'
  },
  en: {
      inventory: 'Inventory', vulnerabilities: 'Vulnerabilities', remediation: 'Remediation', addPackageFindings: 'Add all CVEs for this package', addingFindings: 'Adding CVEs…', addingFinding: 'Adding…', addedTick: '✓ Added', removedTick: '✓ Removed', resolveSelected: 'Resolve selected', resolvingSelected: 'Preparing remediations…', noEligiblePlans: 'No plans have enough evidence to apply.', bulkConfirm: 'Eligible plans will be applied sequentially. PolicyKit may request authorization for each package. Confirm', remediationEyebrow: 'RESOLUTION', remediationSubtitle: 'Prepare selected vulnerabilities for review.', remediationPreviewTitle: 'Evidence based plans', remediationPreviewBody: 'SBuln checks fixed versions in OSV and simulates apt. Only plans with sufficient evidence can be applied. Every change requires system authorization.', addToRemediation: 'Add to remediation', removeFromRemediation: 'Remove', clearQueue: 'Clear list', remediationEmpty: 'Add vulnerabilities from the Vulnerabilities tab to prepare them for review.', remediationSource: 'Analysis finding', remediationStatus: 'Awaiting solution assessment', remediationSafety: 'No changes have been applied.', evaluatePlan: 'Evaluate solution and simulate apt', evaluatingPlan: 'Checking advisories and simulating apt…', confidence: 'Confidence', evidence: 'Evidence', plannedCommand: 'Command to be requested', commandUnavailable: 'No safe candidate is available; no command can be prepared.', aptPreview: 'apt preview (simulation, no changes)', applyUpgrade: 'Apply update with system authorization', applyingUpgrade: 'Applying update…', remediationApplied: 'Update completed; reanalyzing vulnerabilities…', remediationFailed: 'The update did not complete successfully.', verificationResolved: 'finding resolved according to OSV', verificationStillPresent: 'finding is still present', verificationUnknown: 'OSV verification unavailable', remediationHistory: 'Recent history', noRemediationHistory: 'No updates have been applied from SBuln yet.', fixedVersion: 'Fixed version', actionSucceeded: 'Completed', actionFailed: 'Failed', showOutput: 'View output', historySaveFailed: 'Could not save result', noCommandOutput: 'No package manager output.', remediationError: 'Could not prepare remediation', settings: 'Settings', settingsSubtitle: 'Customize appearance and language.', appearanceHint: 'Choose the app theme.', languageHint: 'Choose the app language.', localReadOnly: 'Local · approved actions', preferences: 'Preferences', appearance: 'Appearance', light: 'Light', dark: 'Dark', languageLabel: 'Language', inventoryEyebrow: 'SYSTEM', inventorySubtitle: 'Software installed on this device.', refresh: 'Refresh', installedPackages: 'INSTALLED PACKAGES', scanState: 'STATUS', packages: 'Packages', searchPackages: 'Search packages…', name: 'Name', version: 'Version', identifier: 'Identifier', scanHistory: 'Scan history', dateUtc: 'Date (UTC)', added: 'New', changed: 'Changed', removed: 'Removed', securityEyebrow: 'SECURITY', vulnerabilitySubtitle: 'Findings grouped by package.', analyze: 'Analyze', searchFindings: 'Search package or CVE…', loading: 'Loading', updated: 'Updated', error: 'Error', loadPackages: 'Loading installed packages…', noPackages: 'No packages found.', packageCount: n => `${n.toLocaleString('en')} packages`, noHistory: 'No saved scans yet.', noReport: 'Run an analysis to query OSV, NVD, and CISA KEV.', loadingReport: 'Loading saved analysis…', noFindings: 'No findings to show.', resultCount: n => `${n.toLocaleString('en')} findings`, finding: 'finding', findings: 'findings', exploited: 'Exploited', notExploited: 'No known exploitation', noVersion: 'Unknown version', source: 'Source', openLink: 'Open advisory in browser', page: 'Page', noSeverity: 'No severity', lastQuery: 'Checked', analyzing: 'Analyzing', querySources: 'Querying OSV, NVD, and CISA KEV', historyCount: 'Last 30', footer: 'Local inventory', ipcError: 'Tauri IPC bridge is not available.'
  },
};

const severityName = value => String(value || '').toLocaleLowerCase();
const severityRank = value => ({ critical: 0, high: 1, moderate: 2, medium: 2, low: 3 })[severityName(value)] ?? 4;
const cveNumber = finding => finding.aliases.find(alias => /^CVE-\d{4}-\d+$/i.test(alias)) || finding.vulnerability_id;
const cveOrder = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });

export const view = {
  el: id => document.getElementById(id),
  t: key => text[model.preferences.language][key],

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
  },

  renderNavigation() {
    const vulnerabilityTab = model.activeTab === 'vulnerabilities';
    const remediationTab = model.activeTab === 'remediation';
    const settingsTab = model.activeTab === 'settings';
    this.el('inventory-page').hidden = vulnerabilityTab || remediationTab || settingsTab;
    this.el('vulnerabilities-page').hidden = !vulnerabilityTab;
    this.el('remediation-page').hidden = !remediationTab;
    this.el('settings-page').hidden = !settingsTab;
    this.el('nav-inventory').classList.toggle('active', !vulnerabilityTab && !remediationTab && !settingsTab);
    this.el('nav-vulnerabilities').classList.toggle('active', vulnerabilityTab);
    this.el('vulnerabilities-count').textContent = (model.report?.total_findings ?? model.report?.matching_findings ?? 0).toLocaleString(model.preferences.language);
    this.el('nav-remediation').classList.toggle('active', remediationTab);
    this.el('nav-settings').classList.toggle('active', settingsTab);
    this.el('breadcrumb').textContent = this.t(settingsTab ? 'settings' : remediationTab ? 'remediation' : vulnerabilityTab ? 'vulnerabilities' : 'inventory');
    this.renderRemediation();
  },

  renderInventory() {
    const packages = model.visiblePackages;
    this.el('total').textContent = model.packages.length.toLocaleString(model.preferences.language);
    this.el('state').textContent = model.error ? this.t('error') : model.loading ? (model.loadingPhase || this.t('loading')) : this.t('updated');
    this.el('time').textContent = model.error || `${this.t('lastQuery')} · ${new Date().toLocaleTimeString(model.preferences.language, { hour: '2-digit', minute: '2-digit' })}`;
    this.el('count').textContent = this.t('packageCount')(packages.length);
    this.el('empty').textContent = model.error || (packages.length ? '' : model.loading ? this.t('loadPackages') : this.t('noPackages'));
    const rows = this.el('rows');
    rows.replaceChildren();
    for (const item of packages) {
      const row = document.createElement('tr');
      for (const value of [item.name, item.version, item.id]) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      }
      rows.append(row);
    }
  },

  renderHistory() {
    const rows = this.el('history-rows');
    rows.replaceChildren();
    for (const scan of model.scans) {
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
  },

  renderAnalysisProgress() {
    this.el('analysis-state').textContent = `${this.t('querySources')} · ${model.analysisSeconds}s`;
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
      group.className = 'package-group';
      group.dataset.packageId = packageId;
      group.open = openPackages.has(packageId);
      const summary = document.createElement('summary');
      const identity = document.createElement('span');
      identity.className = 'package-name';
      const packageInfo = model.packages.find(item => item.id === packageId);
      const name = document.createElement('strong');
      name.textContent = packageInfo?.name || packageId;
      const version = document.createElement('small');
      version.textContent = packageInfo?.version || this.t('noVersion');
      identity.append(name, version);
      const count = document.createElement('span');
      count.className = 'package-count';
      count.textContent = `${packageFindings.length} ${packageFindings.length === 1 ? this.t('finding') : this.t('findings')}`;
      const exploitedCount = packageFindings.filter(item => item.known_exploited).length;
      summary.append(identity, count);
      if (exploitedCount) {
        const badge = document.createElement('span');
        badge.className = 'package-critical';
        badge.textContent = `${exploitedCount} ${this.t('exploited').toLocaleLowerCase(model.preferences.language)}`;
        summary.append(badge);
      }
      group.append(summary);
      const groupActions = document.createElement('div'); groupActions.className = 'package-group-actions';
      const addAll = document.createElement('button'); addAll.type = 'button'; addAll.className = 'button secondary package-add-all'; addAll.textContent = model.packageAdding === packageId ? this.t('addingFindings') : this.t('addPackageFindings'); addAll.disabled = model.packageAdding === packageId;
      addAll.addEventListener('click', event => { event.preventDefault(); event.stopPropagation(); window.__SBULN_CONTROLLER__?.addPackageFindings(packageId); });
      groupActions.append(addAll); group.append(groupActions);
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
    this.el('remediation-count').textContent = String(model.remediationItems.length);
    for (const item of model.remediationItems) {
      const card = document.createElement('article');
      card.className = 'surface remediation-card';
      const heading = document.createElement('div');
      heading.className = 'remediation-card-heading';
      const title = document.createElement('div');
      const id = document.createElement('strong');
      id.textContent = item.aliases.find(alias => alias.startsWith('CVE-')) || item.vulnerability_id;
      const packageLine = document.createElement('p');
      const pkg = model.packages.find(candidate => candidate.id === item.package_id);
      packageLine.textContent = `${pkg?.name || item.package_id} · ${pkg?.version || this.t('noVersion')}`;
      title.append(id, packageLine);
      const remove = document.createElement('button');
      remove.type = 'button'; remove.className = 'button secondary'; remove.textContent = this.t('removeFromRemediation');
      remove.addEventListener('click', () => { model.remediationItems = model.remediationItems.filter(candidate => candidate.key !== item.key); localStorage.setItem('sbuln-remediation-queue', JSON.stringify(model.remediationItems)); delete model.remediationPlans[item.key]; this.renderRemediation(); });
      heading.append(title, remove);
      const summary = document.createElement('p'); summary.className = 'finding-summary'; summary.textContent = item.summary || '';
      const status = document.createElement('p'); status.className = 'remediation-status'; status.textContent = `${this.t('remediationStatus')} · ${this.t('remediationSource')}: ${item.source}`;
      card.append(heading, summary);
      if (item.remediationResult) {
        const result = document.createElement('p'); result.className = item.remediationResult.success ? 'remediation-success' : 'remediation-status';
        const verificationText = ({ resolved: this.t('verificationResolved'), 'still-present': this.t('verificationStillPresent'), unknown: this.t('verificationUnknown') })[item.remediationResult.verification] || '';
        result.textContent = item.remediationResult.success ? `${this.t('remediationApplied')}${verificationText ? ` · ${verificationText}` : ''}` : this.t('remediationFailed');
        const output = document.createElement('pre'); output.className = 'remediation-output'; output.textContent = item.remediationResult.output || this.t('noCommandOutput');
        card.append(result, output);
        if (item.remediationResult.history_error) { const historyError = document.createElement('p'); historyError.className = 'remediation-error'; historyError.textContent = `${this.t('historySaveFailed')}: ${item.remediationResult.history_error}`; card.append(historyError); }
      } else {
        const plan = model.remediationPlans[item.key];
        const error = item.planError || item.remediationError;
        if (error) { const errorLine = document.createElement('p'); errorLine.className = 'remediation-error'; errorLine.textContent = error; card.append(errorLine); }
        if (!plan) {
          const prepare = document.createElement('button'); prepare.type = 'button'; prepare.className = 'button secondary';
          prepare.textContent = model.remediationLoading[item.key] ? this.t('evaluatingPlan') : this.t('evaluatePlan');
          prepare.disabled = !!model.remediationLoading[item.key];
          prepare.addEventListener('click', () => window.__SBULN_CONTROLLER__?.prepareRemediation(item));
          card.append(prepare);
        } else {
          const planStatus = document.createElement('p'); planStatus.className = plan.can_apply ? 'remediation-success' : 'remediation-status';
          planStatus.textContent = `${this.t('confidence')}: ${plan.confidence} · ${plan.recommendation}`;
          const source = document.createElement('a'); source.href = plan.evidence_url; source.target = '_blank'; source.rel = 'noreferrer'; source.textContent = `${this.t('evidence')}: OSV`;
          const commandLabel = document.createElement('p'); commandLabel.className = 'muted remediation-safety'; commandLabel.textContent = this.t('plannedCommand');
          const command = document.createElement('pre'); command.className = 'remediation-output'; command.textContent = plan.candidate_version ? `pkexec apt-get --yes install --only-upgrade -- ${plan.package_name}=${plan.candidate_version}` : this.t('commandUnavailable');
          const simulationLabel = document.createElement('p'); simulationLabel.className = 'muted remediation-safety'; simulationLabel.textContent = this.t('aptPreview');
          const simulation = document.createElement('pre'); simulation.className = 'remediation-output'; simulation.textContent = plan.simulation || this.t('noCommandOutput');
          card.append(status, planStatus, source, commandLabel, command, simulationLabel, simulation);
          if (plan.reason) { const reason = document.createElement('p'); reason.className = 'remediation-error'; reason.textContent = plan.reason; card.append(reason); }
          const apply = document.createElement('button'); apply.type = 'button'; apply.className = 'button primary';
          apply.textContent = model.remediationLoading[item.key] ? this.t('applyingUpgrade') : this.t('applyUpgrade'); apply.disabled = !plan.can_apply || !!model.remediationLoading[item.key];
          apply.addEventListener('click', () => window.__SBULN_CONTROLLER__?.executeRemediation(item));
          card.append(apply);
        }
      }
      container.append(card);
    }
    this.el('remediation-empty').textContent = model.remediationItems.length ? '' : this.t('remediationEmpty');
    this.el('clear-remediation').disabled = model.remediationItems.length === 0;
    this.el('resolve-remediation').disabled = model.remediationItems.length === 0 || !!model.bulkRemediation;
    this.el('resolve-remediation').textContent = model.bulkRemediation ? this.t('resolvingSelected') : this.t('resolveSelected');
    const history = this.el('remediation-history-list');
    history.replaceChildren();
    for (const action of model.remediationHistory) {
      const row = document.createElement('article'); row.className = 'remediation-history-row';
      const summary = document.createElement('div');
      const name = document.createElement('strong'); name.textContent = `${action.package_name} · ${action.vulnerability_id}`;
      const detail = document.createElement('small'); detail.textContent = `${this.t('fixedVersion')}: ${action.fixed_version} · ${new Date(action.created_at * 1000).toLocaleString(model.preferences.language)}`;
      summary.append(name, detail);
      const state = document.createElement('span'); state.className = action.success ? 'remediation-success' : 'remediation-error'; state.textContent = action.success ? this.t('actionSucceeded') : this.t('actionFailed');
      const output = document.createElement('details'); const outputSummary = document.createElement('summary'); outputSummary.textContent = this.t('showOutput'); const pre = document.createElement('pre'); pre.className = 'remediation-output'; pre.textContent = action.output || this.t('noCommandOutput'); output.append(outputSummary, pre);
      row.append(summary, state, output); history.append(row);
    }
    this.el('remediation-history-empty').hidden = model.remediationHistory.length > 0;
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
    const action = document.createElement('button');
    action.type = 'button'; action.className = 'button secondary remediation-add';
    const key = `${finding.package_id}|${finding.vulnerability_id}`;
    const queued = model.remediationItems.some(item => item.key === key);
    action.textContent = this.t(queued ? 'removeFromRemediation' : 'addToRemediation');
    action.addEventListener('click', () => window.__SBULN_CONTROLLER__?.toggleRemediationFinding(finding, action));
    card.append(action);
    return card;
  },
};
