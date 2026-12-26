import { model } from './model.js';
import { view } from './view.js';

const withTimeout = (promise, milliseconds = 20000) => Promise.race([
  promise,
  new Promise((_, reject) => setTimeout(() => reject(new Error(`Tauri no respondió en ${Math.round(milliseconds / 1000)} s`)), milliseconds)),
]);

let searchTimer;
let pageRequest = 0;
let legacyQueueMigration;
let remediationQueueRevision = 0;

async function ensureLegacyQueueMigrated() {
  if (!legacyQueueMigration) {
    legacyQueueMigration = (async () => {
      let legacy = [];
      try { legacy = JSON.parse(localStorage.getItem('sbuln-remediation-queue') || '[]'); }
      catch (error) { console.warn('La cola antigua de Remediación no se pudo leer:', error); }
      if (Array.isArray(legacy) && legacy.length) {
        const valid = legacy.filter(item => item?.package_id && item?.vulnerability_id);
        await window.__TAURI__.core.invoke('import_remediation_findings', { findings: valid });
      }
      // Remove only after successful import, so an unavailable database can retry.
      try { localStorage.removeItem('sbuln-remediation-queue'); } catch {}
    })().catch(error => {
      legacyQueueMigration = null;
      throw error;
    });
  }
  return legacyQueueMigration;
}

export const controller = {
  async loadInventory() {
    model.loading = true;
    model.error = null;
    model.loadingPhase = view.t('loading');
    try {
      view.render();
      view.el('refresh').disabled = true;
      const invoke = window.__TAURI__?.core?.invoke;
      if (typeof invoke !== 'function') throw new Error(view.t('ipcError'));
      model.packages = await withTimeout(invoke('get_software'));
      try {
        const history = await withTimeout(invoke('get_scan_history'));
        model.scans = history.scans;
        model.latestScan = model.scans[0] ?? null;
      } catch (error) {
        console.warn('Historial no disponible:', error);
        model.scans = [];
        model.latestScan = null;
      }
    } catch (error) {
      model.error = error instanceof Error ? error.message : String(error);
      console.error('No se pudo cargar el inventario:', error);
    } finally {
      model.loading = false;
      model.loadingPhase = '';
      const refresh = view.el('refresh');
      if (refresh) refresh.disabled = false;
      try {
        view.renderInventory();
        view.renderHistory();
      } catch (renderError) {
        const empty = view.el('empty');
        if (empty) empty.textContent = `${view.t('error')}: ${renderError.message}`;
        console.error('Falló el render del inventario:', renderError);
      }
    }
  },

  async loadFindings(page = 1, query = model.vulnerabilityQuery) {
    const request = ++pageRequest;
    model.vulnerabilityLoading = true;
    view.renderVulnerabilities();
    try {
      const result = await window.__TAURI__.core.invoke('get_vulnerability_findings_page', {
        page, query, severity: model.vulnerabilitySeverity, exploited: model.vulnerabilityExploited,
      });
      if (request === pageRequest) {
        model.report = result;
        model.analysisError = null;
      }
    } catch (error) {
      if (request === pageRequest) {
        model.analysisError = error instanceof Error ? error.message : String(error);
        console.error('No se pudo cargar el informe:', error);
      }
    } finally {
      if (request === pageRequest) {
        model.vulnerabilityLoading = false;
        view.renderVulnerabilities();
      }
    }
  },

  async analyze() {
    model.analyzing = true;
    model.analysisError = null;
    model.analysisSeconds = 0;
    const started = Date.now();
    const timer = setInterval(() => {
      model.analysisSeconds = Math.floor((Date.now() - started) / 1000);
      view.renderAnalysisProgress();
    }, 1000);
    view.renderVulnerabilities();
    try {
      model.report = await window.__TAURI__.core.invoke('analyze_vulnerabilities');
      model.vulnerabilityPage = 1;
      return true;
    } catch (error) {
      model.analysisError = error instanceof Error ? error.message : String(error);
      console.error('Falló el análisis:', error);
      return false;
    } finally {
      clearInterval(timer);
      model.analyzing = false;
      view.renderVulnerabilities();
    }
  },

  async preparePackageRemediation(packageId) {
    model.remediationErrors ||= {};
    delete model.remediationErrors[packageId];
    model.remediationLoading[packageId] = true;
    view.renderRemediation();
    try {
      const pkg = model.packages.find(candidate => candidate.id === packageId);
      if (!pkg) throw new Error('El paquete ya no está en el inventario actual.');
      const vulnerabilityIds = model.remediationItems
        .filter(item => item.package_id === packageId)
        .map(item => item.vulnerability_id);
      const plan = await window.__TAURI__.core.invoke('get_package_remediation_plan', {
        packageId,
        packageVersion: pkg.version,
        vulnerabilityIds,
      });
      model.remediationPlans[packageId] = plan;
    } catch (error) {
      model.remediationErrors[packageId] = error instanceof Error ? error.message : String(error);
    } finally {
      delete model.remediationLoading[packageId];
      view.renderRemediation();
    }
  },

  async addPackageFindings(packageId) {
    if (model.bulkRemediation) return;
    if (model.packagesAdding[packageId] || model.packagesRemoving[packageId]) return;
    remediationQueueRevision += 1;
    model.packagesAdding[packageId] = true;
    view.renderVulnerabilities();
    try {
      // Do not block this click on importing a potentially huge legacy queue.
      // The storage layer serializes both operations; the follow-up queue reload
      // still waits for migration before showing the complete persisted state.
      const findings = await window.__TAURI__.core.invoke('get_package_vulnerability_findings', { packageId });
      if (!Array.isArray(findings) || findings.length === 0) {
        throw new Error('El último análisis no contiene CVE para este paquete. Vuelve a analizar Vulnerabilities.');
      }
      const merged = new Map(model.remediationItems
        .filter(item => item.package_id !== packageId)
        .map(item => [item.key, item]));
      for (const finding of findings) {
        const key = `${finding.package_id}|${finding.vulnerability_id}`;
        merged.set(key, { ...finding, key });
      }
      model.remediationItems = [...merged.values()];
      delete model.remediationPlans[packageId];
      delete model.remediationErrors[packageId];
      view.renderRemediation();
      this.loadRemediationQueue().catch(error => console.warn('La cola se actualizará al terminar la carga:', error));
    } catch (error) {
      console.error('No se pudieron añadir los hallazgos del paquete:', error);
      window.alert(error instanceof Error ? error.message : String(error));
    } finally {
      delete model.packagesAdding[packageId];
      view.renderVulnerabilities();
    }
  },

  async loadRemediationQueue() {
    const revision = remediationQueueRevision;
    await ensureLegacyQueueMigrated();
    const saved = await window.__TAURI__.core.invoke('get_remediation_queue');
    if (revision !== remediationQueueRevision) return;
    model.remediationItems = saved.map(item => ({ ...item, key: `${item.package_id}|${item.vulnerability_id}` }));
    model.remediationPlans = {};
    view.renderRemediation(); view.renderVulnerabilities();
  },

  async removeRemediationPackage(packageId) {
    if (model.bulkRemediation) return;
    if (model.packagesAdding[packageId] || model.packagesRemoving[packageId]) return;
    remediationQueueRevision += 1;
    model.packagesRemoving[packageId] = true;
    view.renderVulnerabilities();
    try {
      await ensureLegacyQueueMigrated();
      await window.__TAURI__.core.invoke('remove_remediation_package', { packageId });
      model.remediationItems = model.remediationItems.filter(item => item.package_id !== packageId);
      delete model.remediationPlans[packageId];
      delete model.remediationErrors[packageId];
      view.renderRemediation();
    } catch (error) {
      console.error('No se pudo quitar el paquete de Remediation:', error);
      window.alert(error instanceof Error ? error.message : String(error));
    } finally {
      delete model.packagesRemoving[packageId];
      view.renderVulnerabilities();
    }
  },

  async resolveAllRemediation() {
    if (model.bulkRemediation) return;
    model.bulkRemediation = true;
    model.bulkRemediationError = null;
    model.remediationNotice = null;
    view.renderRemediation();
    try {
      const packageIds = [...new Set(model.remediationItems.map(item => item.package_id))];
      model.bulkRemediationTotal = packageIds.length;
      model.bulkRemediationStage = 'plan';
      for (const [index, packageId] of packageIds.entries()) {
        model.bulkRemediationPackage = packageId;
        model.bulkRemediationIndex = index + 1;
        view.renderRemediation();
        // A non-applicable plan can become applicable after apt metadata changes.
        // Retry those on every explicit bulk evaluation instead of reusing stale
        // "no candidate" results from an earlier click.
        if (!model.remediationPlans[packageId]?.can_apply) {
          await this.preparePackageRemediation(packageId);
        }
      }
      const eligible = packageIds.filter(packageId => model.remediationPlans[packageId]?.can_apply);
      if (!eligible.length) {
        model.bulkRemediationError = view.t('remediationBulkFailed');
        return;
      }
      const names = eligible.map(packageId => model.remediationPlans[packageId].package_name).join(', ');
      if (!window.confirm(`${view.t('bulkConfirm')} (${eligible.length}): ${names}`)) return;
      model.bulkRemediationStage = 'update';
      model.bulkRemediationTotal = eligible.length;
      for (const [index, packageId] of eligible.entries()) {
        model.bulkRemediationPackage = packageId;
        model.bulkRemediationIndex = index + 1;
        view.renderRemediation();
        await this.executePackageRemediation(packageId, true);
      }
    } catch (error) {
      model.bulkRemediationError = `${view.t('error')}: ${error instanceof Error ? error.message : String(error)}`;
      console.error('Falló la actualización de paquetes:', error);
    } finally {
      model.bulkRemediation = false;
      model.bulkRemediationStage = null;
      model.bulkRemediationPackage = null;
      view.renderRemediation();
    }
  },

  async loadRemediationHistory() {
    try {
      model.remediationHistory = await window.__TAURI__.core.invoke('get_remediation_history');
      view.renderRemediation();
    } catch (error) {
      console.warn('Historial de remediación no disponible:', error);
    }
  },

  async executePackageRemediation(packageId, confirmed = false) {
    const plan = model.remediationPlans[packageId];
    if (!plan?.can_apply || model.remediationLoading[packageId]) return;
    const items = model.remediationItems.filter(item => item.package_id === packageId);
    const vulnerabilityIds = items.map(item => item.vulnerability_id);
    const coveredIds = new Set(plan.covered_findings.map(finding => finding.vulnerability_id));
    const accepted = confirmed || window.confirm(`${view.t('confirmPackageUpgrade')}\n\n${plan.package_name}: ${plan.installed_version} → ${plan.candidate_version}\n${plan.covered_findings.length} CVE se podrían corregir.\n\n¿Continuar?`);
    if (!accepted) return;
    model.remediationLoading[packageId] = true;
    for (const item of items) delete item.remediationError;
    view.renderRemediation();
    try {
      const result = await window.__TAURI__.core.invoke('execute_remediation', {
        packageId: plan.package_id,
        packageName: plan.package_name,
        candidateVersion: plan.candidate_version,
        simulation: plan.simulation,
        installedVersion: plan.installed_version,
        vulnerabilityIds,
        coveredVulnerabilityIds: [...coveredIds],
      });
      for (const item of items) {
        if (coveredIds.has(item.vulnerability_id)) item.remediationResult = { ...result, verification: result.success ? 'unknown' : null };
      }
      delete model.remediationPlans[packageId];
      if (result.success) {
        let queueRemoved = false;
        try {
          remediationQueueRevision += 1;
          await window.__TAURI__.core.invoke('remove_remediation_package', { packageId });
          queueRemoved = true;
          model.remediationItems = model.remediationItems.filter(item => item.package_id !== packageId);
          delete model.remediationErrors[packageId];
          model.remediationNotice = {
            type: 'success',
            text: view.t('packageUpdatedRemoved')(plan.package_name, plan.candidate_version),
          };
        } catch (error) {
          model.remediationNotice = {
            type: 'warning',
            text: view.t('packageUpdatedRemovalFailed')(
              plan.package_name,
              plan.candidate_version,
              error instanceof Error ? error.message : String(error),
            ),
          };
          console.error('El paquete se actualizó, pero no se pudo quitar de Remediation:', error);
        }
        view.renderRemediation();
        if (model.bulkRemediation) {
          model.bulkRemediationStage = 'verify';
          view.renderRemediation();
        }
        try {
          const [liveIds] = await Promise.all([
            window.__TAURI__.core.invoke('get_live_package_vulnerability_ids', { packageId }),
            this.loadInventory(),
          ]);
          const liveIdSet = new Set(liveIds);
          const remainingIds = [...coveredIds].filter(id => liveIdSet.has(id));
          for (const item of items) {
            if (coveredIds.has(item.vulnerability_id)) {
              item.remediationResult.verification = liveIdSet.has(item.vulnerability_id) ? 'still-present' : 'resolved';
            }
          }
          if (queueRemoved) {
            model.remediationNotice = remainingIds.length
              ? { type: 'warning', text: view.t('packageUpdatedRemovedWithFindings')(plan.package_name, plan.candidate_version, remainingIds.length) }
              : { type: 'success', text: view.t('packageUpdatedRemovedVerified')(plan.package_name, plan.candidate_version, coveredIds.size) };
          }
        } catch (error) {
          const detail = error instanceof Error ? error.message : String(error);
          model.remediationNotice = {
            type: 'warning',
            text: queueRemoved
              ? view.t('packageUpdatedVerificationFailed')(plan.package_name, plan.candidate_version, detail)
              : `${view.t('packageUpdatedRemovalFailed')(plan.package_name, plan.candidate_version, detail)} · ${view.t('remediationVerificationUnavailable')}`,
          };
        }
        view.renderRemediation();
      } else {
        model.remediationNotice = {
          type: 'error',
          text: view.t('packageUpdateFailed')(
            plan.package_name,
            (result.output || view.t('remediationFailed')).slice(0, 400),
          ),
        };
        view.renderRemediation();
      }
      this.loadRemediationHistory();
    } catch (error) {
      model.remediationNotice = {
        type: 'error',
        text: view.t('packageUpdateFailed')(plan.package_name, error instanceof Error ? error.message : String(error)),
      };
      for (const item of items) {
        if (coveredIds.has(item.vulnerability_id)) item.remediationError = error instanceof Error ? error.message : String(error);
      }
      view.renderRemediation();
    } finally {
      delete model.remediationLoading[packageId];
      view.renderRemediation();
    }
  },

  async evaluateCleanup() {
    model.cleanupLoading = true;
    model.cleanupResult = null;
    view.renderRemediation();
    try {
      model.cleanupPlan = await window.__TAURI__.core.invoke('get_cleanup_plan');
    } catch (error) {
      model.cleanupPlan = null;
      model.cleanupResult = { error: error instanceof Error ? error.message : String(error) };
    } finally {
      model.cleanupLoading = false;
      view.renderRemediation();
    }
  },

  async applyCleanup() {
    const plan = model.cleanupPlan;
    if (!plan?.can_apply || model.cleanupApplying) return;
    if (!window.confirm(`${view.t('confirmCleanup')}\n\n${plan.packages.join(', ')}\n\n${plan.simulation}\n\n¿Continuar?`)) return;
    model.cleanupApplying = true;
    model.cleanupResult = null;
    view.renderRemediation();
    try {
      model.cleanupResult = await window.__TAURI__.core.invoke('execute_cleanup', { approvedSimulation: plan.simulation });
      model.cleanupPlan = null;
      await this.loadInventory();
    } catch (error) {
      model.cleanupResult = { error: error instanceof Error ? error.message : String(error) };
    } finally {
      model.cleanupApplying = false;
      view.renderRemediation();
    }
  },

  setTab(tab) {
    model.activeTab = tab;
    view.renderNavigation();
  },

  bind() {
    view.applyPreferences();
    view.el('theme-select').addEventListener('change', event => {
      model.preferences.theme = event.target.value;
      localStorage.setItem('sbuln-theme', event.target.value);
      view.render();
    });
    view.el('language-select').addEventListener('change', event => {
      model.preferences.language = event.target.value;
      localStorage.setItem('sbuln-language', event.target.value);
      view.render();
    });
    view.el('nav-inventory').addEventListener('click', () => this.setTab('inventory'));
    view.el('nav-vulnerabilities').addEventListener('click', () => this.setTab('vulnerabilities'));
    view.el('nav-remediation').addEventListener('click', () => this.setTab('remediation'));
    view.el('nav-cleanup').addEventListener('click', () => this.setTab('cleanup'));
    view.el('nav-settings').addEventListener('click', () => this.setTab('settings'));
    view.el('clear-remediation').addEventListener('click', async () => {
      if (model.bulkRemediation) return;
      remediationQueueRevision += 1;
      try {
        await ensureLegacyQueueMigrated();
        await window.__TAURI__.core.invoke('clear_remediation_queue');
        try { localStorage.removeItem('sbuln-remediation-queue'); } catch {}
        model.remediationItems = [];
        model.remediationPlans = {};
        model.remediationErrors = {};
        view.renderRemediation();
        view.renderVulnerabilities();
      } catch (error) {
        console.error('No se pudo vaciar la cola de Remediation:', error);
        window.alert(error instanceof Error ? error.message : String(error));
      }
    });
    view.el('resolve-remediation').addEventListener('click', () => this.resolveAllRemediation());
    view.el('evaluate-cleanup').addEventListener('click', () => this.evaluateCleanup());
    view.el('apply-cleanup').addEventListener('click', () => this.applyCleanup());
    view.el('refresh').addEventListener('click', () => this.loadInventory());
    view.el('analyze').addEventListener('click', () => this.analyze());
    view.el('search').addEventListener('input', event => {
      model.query = event.target.value;
      model.inventoryPage = 1;
      view.renderInventory();
    });
    view.el('vulnerability-search').addEventListener('input', event => {
      model.vulnerabilityQuery = event.target.value;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => this.loadFindings(1, model.vulnerabilityQuery), 350);
    });
    view.el('vulnerability-search').addEventListener('keydown', event => {
      if (event.key !== 'Enter') return;
      clearTimeout(searchTimer);
      this.loadFindings(1, model.vulnerabilityQuery);
    });
    view.el('severity-filter').addEventListener('change', event => {
      model.vulnerabilitySeverity = event.target.value;
      this.loadFindings(1);
    });
    view.el('exploited-filter').addEventListener('change', event => {
      model.vulnerabilityExploited = event.target.value;
      this.loadFindings(1);
    });
    view.el('findings-prev').addEventListener('click', () => this.loadFindings((model.report?.page ?? 1) - 1));
    view.el('findings-next').addEventListener('click', () => this.loadFindings((model.report?.page ?? 1) + 1));
    view.el('inventory-prev').addEventListener('click', () => { model.inventoryPage -= 1; view.renderInventory(); });
    view.el('inventory-next').addEventListener('click', () => { model.inventoryPage += 1; view.renderInventory(); });
    view.el('history-prev').addEventListener('click', () => { model.historyPage -= 1; view.renderHistory(); });
    view.el('history-next').addEventListener('click', () => { model.historyPage += 1; view.renderHistory(); });
    view.el('remediation-prev').addEventListener('click', () => { model.remediationPage -= 1; view.renderRemediation(); });
    view.el('remediation-next').addEventListener('click', () => { model.remediationPage += 1; view.renderRemediation(); });
    view.el('remediation-history-prev').addEventListener('click', () => { model.remediationHistoryPage -= 1; view.renderRemediation(); });
    view.el('remediation-history-next').addEventListener('click', () => { model.remediationHistoryPage += 1; view.renderRemediation(); });
    view.el('cleanup-prev').addEventListener('click', () => { model.cleanupPage -= 1; view.renderCleanup(); });
    view.el('cleanup-next').addEventListener('click', () => { model.cleanupPage += 1; view.renderCleanup(); });
    this.loadInventory().then(() => this.loadFindings(1, model.vulnerabilityQuery));
    this.loadRemediationHistory();
    this.loadRemediationQueue();
  },
};
