import { model } from './model.js';

const text = {
  es: {
      inventory: 'Inventario', vulnerabilities: 'Vulnerabilidades', settings: 'Ajustes', settingsSubtitle: 'Personaliza la apariencia y el idioma.', appearanceHint: 'Elige el tema de la aplicación.', languageHint: 'Elige el idioma de la aplicación.', localReadOnly: 'Local · solo lectura', preferences: 'Preferencias', appearance: 'Apariencia', light: 'Claro', dark: 'Oscuro', languageLabel: 'Idioma', inventoryEyebrow: 'SISTEMA', inventorySubtitle: 'Software instalado en este equipo.', refresh: 'Actualizar', installedPackages: 'PAQUETES INSTALADOS', scanState: 'ESTADO', packages: 'Paquetes', searchPackages: 'Buscar paquetes…', name: 'Nombre', version: 'Versión', identifier: 'Identificador', scanHistory: 'Historial de escaneos', dateUtc: 'Fecha (UTC)', added: 'Nuevos', changed: 'Cambios', removed: 'Quitados', securityEyebrow: 'SEGURIDAD', vulnerabilitySubtitle: 'Hallazgos agrupados por paquete.', analyze: 'Analizar', searchFindings: 'Buscar paquete o CVE…', loading: 'Cargando', updated: 'Actualizado', error: 'Error', loadPackages: 'Cargando paquetes instalados…', noPackages: 'No se encontraron paquetes.', packageCount: n => `${n.toLocaleString('es')} paquetes`, noHistory: 'Todavía no hay escaneos guardados.', noReport: 'Ejecuta un análisis para consultar OSV, NVD y CISA KEV.', loadingReport: 'Cargando análisis guardado…', noFindings: 'No hay hallazgos para mostrar.', resultCount: n => `${n.toLocaleString('es')} hallazgos`, finding: 'hallazgo', findings: 'hallazgos', exploited: 'Explotada', notExploited: 'Sin explotación conocida', noVersion: 'Versión desconocida', source: 'Fuente', openLink: 'Abrir aviso en el navegador', page: 'Página', noSeverity: 'Sin severidad', lastQuery: 'Consulta', analyzing: 'Analizando', querySources: 'Consultando OSV, NVD y CISA KEV', historyCount: 'Últimos 30', footer: 'Inventario local', ipcError: 'El puente IPC de Tauri no está disponible.'
  },
  en: {
      inventory: 'Inventory', vulnerabilities: 'Vulnerabilities', settings: 'Settings', settingsSubtitle: 'Customize appearance and language.', appearanceHint: 'Choose the app theme.', languageHint: 'Choose the app language.', localReadOnly: 'Local · read only', preferences: 'Preferences', appearance: 'Appearance', light: 'Light', dark: 'Dark', languageLabel: 'Language', inventoryEyebrow: 'SYSTEM', inventorySubtitle: 'Software installed on this device.', refresh: 'Refresh', installedPackages: 'INSTALLED PACKAGES', scanState: 'STATUS', packages: 'Packages', searchPackages: 'Search packages…', name: 'Name', version: 'Version', identifier: 'Identifier', scanHistory: 'Scan history', dateUtc: 'Date (UTC)', added: 'Added', changed: 'Changed', removed: 'Removed', securityEyebrow: 'SECURITY', vulnerabilitySubtitle: 'Findings grouped by package.', analyze: 'Analyze', searchFindings: 'Search package or CVE…', loading: 'Loading', updated: 'Updated', error: 'Error', loadPackages: 'Loading installed packages…', noPackages: 'No packages found.', packageCount: n => `${n.toLocaleString('en')} packages`, noHistory: 'No saved scans yet.', noReport: 'Run an analysis to query OSV, NVD, and CISA KEV.', loadingReport: 'Loading saved analysis…', noFindings: 'No findings to show.', resultCount: n => `${n.toLocaleString('en')} findings`, finding: 'finding', findings: 'findings', exploited: 'Exploited', notExploited: 'No known exploitation', noVersion: 'Unknown version', source: 'Source', openLink: 'Open advisory in browser', page: 'Page', noSeverity: 'No severity', lastQuery: 'Checked', analyzing: 'Analyzing', querySources: 'Querying OSV, NVD, and CISA KEV', historyCount: 'Last 30', footer: 'Local inventory', ipcError: 'Tauri IPC bridge is not available.'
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
  },

  renderNavigation() {
    const vulnerabilityTab = model.activeTab === 'vulnerabilities';
    const settingsTab = model.activeTab === 'settings';
    this.el('inventory-page').hidden = vulnerabilityTab || settingsTab;
    this.el('vulnerabilities-page').hidden = !vulnerabilityTab;
    this.el('settings-page').hidden = !settingsTab;
    this.el('nav-inventory').classList.toggle('active', !vulnerabilityTab && !settingsTab);
    this.el('nav-vulnerabilities').classList.toggle('active', vulnerabilityTab);
    this.el('nav-settings').classList.toggle('active', settingsTab);
    this.el('breadcrumb').textContent = this.t(settingsTab ? 'settings' : vulnerabilityTab ? 'vulnerabilities' : 'inventory');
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
