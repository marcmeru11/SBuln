import { model } from './model.js';

const PAGE_SIZE = 50;

export const view = {
  el: id => document.getElementById(id),

  render() {
    this.renderInventory();
    this.renderHistory();
    this.renderVulnerabilities();
    this.renderNavigation();
  },

  renderInventory() {
    const scan = model.latestScan;
    const packages = model.visible;
    this.el('total').textContent = model.packages.length.toLocaleString('es');
    this.el('state').textContent = model.error ? 'Error' : model.loading ? (model.loadingPhase || 'Cargando') : 'Actualizado';
    this.el('time').textContent = model.error || `Última consulta · ${new Date().toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit' })}`;
    this.el('changes').textContent = scan ? String(scan.added_count + scan.changed_count + scan.removed_count) : '—';
    this.el('change-detail').textContent = scan ? `${scan.added_count} nuevos · ${scan.changed_count} actualizados · ${scan.removed_count} quitados` : 'Sin comparación previa';
    this.el('count').textContent = `${packages.length.toLocaleString('es')} paquetes`;
    this.el('empty').textContent = model.error || (packages.length ? '' : model.loading ? 'Cargando paquetes instalados…' : 'No se encontraron paquetes instalados.');

    const rows = this.el('rows');
    rows.replaceChildren();
    for (const packageInfo of packages) {
      const row = document.createElement('tr');
      for (const value of [packageInfo.name, packageInfo.version, 'dpkg', packageInfo.id]) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      }
      rows.append(row);
    }
  },

  renderHistory() {
    const historyRows = this.el('history-rows');
    historyRows.replaceChildren();
    for (const item of model.scans) {
      const row = document.createElement('tr');
      const values = [`#${item.id}`, new Date(item.scanned_at * 1000).toISOString().replace('T', ' ').slice(0, 19), item.package_count, item.added_count, item.changed_count, item.removed_count];
      for (const value of values) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      }
      historyRows.append(row);
    }
    this.el('history-empty').textContent = model.scans.length ? '' : 'Todavía no hay escaneos guardados.';
  },

  renderAnalysisProgress() {
    this.el('analysis-state').textContent = `Consultando OSV, NVD y CISA KEV · ${model.analysisSeconds}s`;
    const spinner = this.el('analysis-spinner');
    if (spinner) spinner.hidden = false;
    this.el('analyze').textContent = 'Analizando…';
  },

  renderVulnerabilities() {
    const report = model.report;
    const total = report?.total_findings ?? 0;
    const matching = report?.matching_findings ?? 0;
    const pageSize = report?.page_size ?? PAGE_SIZE;
    const currentPage = report?.page ?? model.vulnerabilityPage;
    const pageCount = Math.max(1, Math.ceil(matching / pageSize));
    this.el('analysis-state').textContent = model.analyzing
      ? `Consultando OSV, NVD y CISA KEV · ${model.analysisSeconds}s`
      : model.vulnerabilityLoading && !report
        ? 'Cargando análisis guardado…'
      : report
        ? `${total.toLocaleString('es')} coincidencias · ${new Date(report.scanned_at * 1000).toLocaleString('es')}`
        : 'Aún no analizado';
    const spinner = this.el('analysis-spinner');
    if (spinner) spinner.hidden = !(model.analyzing || model.vulnerabilityLoading && !report);
    this.el('analyze').textContent = model.analyzing ? 'Analizando…' : 'Analizar vulnerabilidades';
    this.el('analyze').disabled = model.analyzing;

    const sourceList = this.el('sources');
    sourceList.replaceChildren();
    for (const source of report?.sources ?? []) {
      const status = document.createElement('span');
      status.className = source.ok ? 'source-ok' : 'source-error';
      status.textContent = `${source.source}: ${source.message}`;
      sourceList.append(status);
    }

    const rows = this.el('finding-rows');
    rows.replaceChildren();
    for (const finding of report?.findings ?? []) {
      const row = document.createElement('tr');
      for (const value of [finding.package_id, finding.aliases.find(alias => alias.startsWith('CVE-')) || finding.vulnerability_id, finding.severity || 'Sin dato', finding.cvss_score ?? '—', finding.known_exploited ? `Sí · ${finding.kev_date_added}` : 'No']) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      }
      const reference = document.createElement('td');
      if (finding.reference) {
        try {
          const link = document.createElement('a');
          const url = new URL(finding.reference);
          if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Esquema de referencia no permitido');
          link.href = url.href;
          link.target = '_blank';
          link.rel = 'noreferrer';
          link.textContent = finding.source;
          reference.append(link);
        } catch {
          reference.textContent = finding.source;
        }
      } else {
        reference.textContent = finding.source;
      }
      row.append(reference);
      rows.append(row);
    }

    const empty = this.el('finding-empty');
    empty.textContent = model.analyzing
      ? 'El análisis continúa en segundo plano. Puedes cambiar de pestaña mientras trabaja.'
      : model.analysisError
        ? `No se pudo completar la consulta: ${model.analysisError}`
        : !report
          ? model.vulnerabilityLoading ? 'Cargando el último informe desde la base local.' : 'Ejecuta un análisis para consultar OSV, NVD y CISA KEV.'
          : matching === 0
            ? model.vulnerabilityQuery ? 'No hay coincidencias para esta búsqueda.' : 'OSV no devolvió coincidencias para los paquetes inventariados.'
            : '';
    this.el('findings-count').textContent = report
      ? `${matching.toLocaleString('es')} resultados${model.vulnerabilityQuery ? ` para «${model.vulnerabilityQuery}»` : ''} · ordenados por severidad y CVSS`
      : '';
    this.el('findings-page-label').textContent = model.vulnerabilityLoading
      ? 'Cargando página…'
      : report ? `Página ${currentPage} de ${pageCount}` : 'Página —';
    this.el('findings-prev').disabled = model.vulnerabilityLoading || model.analyzing || !report || currentPage <= 1;
    this.el('findings-next').disabled = model.vulnerabilityLoading || model.analyzing || !report || currentPage >= pageCount;
  },

  renderNavigation() {
    const vulnerabilities = model.activeTab === 'vulnerabilities';
    this.el('inventory-page').hidden = vulnerabilities;
    this.el('vulnerabilities-page').hidden = !vulnerabilities;
    this.el('nav-inventory').classList.toggle('active', !vulnerabilities);
    this.el('nav-vulnerabilities').classList.toggle('active', vulnerabilities);
    this.el('breadcrumb-current').textContent = vulnerabilities ? 'Vulnerabilidades' : 'Inventario';
  },
};
