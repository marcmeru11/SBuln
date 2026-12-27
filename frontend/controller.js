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
      model.platformInfo = await withTimeout(invoke('get_platform_info'));
      view.renderPlatform();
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

  async saveSecurityUpdateCheckpoint() {
    const payload = {
      version: 1,
      reportScannedAt: model.report?.scanned_at ?? null,
      packageIds: model.securityUpdatePackageIds,
      plans: model.securityUpdatePlans.map(item => ({
        packageId: item.packageId,
        name: item.name,
        installedVersion: item.installedVersion,
        findingCount: item.findingCount ?? item.findings?.length ?? 0,
        plan: item.plan ? {
          package_id: item.plan.package_id,
          package_name: item.plan.package_name,
          installed_version: item.plan.installed_version,
          candidate_version: item.plan.candidate_version,
          update_available: item.plan.update_available,
          can_apply: item.plan.can_apply,
          simulation: item.plan.can_apply && item.plan.simulation.length <= 8_000 ? item.plan.simulation : '',
          covered_findings: item.plan.can_apply ? item.plan.covered_findings.map(finding => ({
            vulnerability_id: finding.vulnerability_id,
            fixed_version: finding.fixed_version,
          })) : [],
          reason: item.plan.reason ? item.plan.reason.slice(0, 500) : null,
        } : null,
        needsRecheck: !!item.plan?.can_apply && item.plan.simulation.length > 8_000,
        status: item.status,
        error: item.error ? item.error.slice(0, 1000) : null,
        remainingFindings: item.remainingFindings ?? null,
        verificationError: item.verificationError ? item.verificationError.slice(0, 1000) : null,
      })),
    };
    await window.__TAURI__.core.invoke('save_security_update_checkpoint', { payload: JSON.stringify(payload) });
    model.securityUpdateCheckpointAt = Date.now();
  },

  async restoreSecurityUpdateCheckpoint() {
    try {
      const saved = await window.__TAURI__.core.invoke('get_security_update_checkpoint');
      if (!saved || Date.now() - saved.saved_at * 1000 >= 60 * 60 * 1000) return;
      const checkpoint = JSON.parse(saved.payload);
      if (checkpoint.version !== 1 || !Array.isArray(checkpoint.packageIds) || !Array.isArray(checkpoint.plans)) return;
      if (checkpoint.reportScannedAt && model.report?.scanned_at !== checkpoint.reportScannedAt) return;
      const installed = new Map(model.packages.map(pkg => [pkg.id, pkg]));
      model.securityUpdatePackageIds = checkpoint.packageIds.filter(id => installed.has(id));
      model.securityUpdatePlans = checkpoint.plans
        .filter(item => installed.has(item.packageId))
        .map(item => {
          const pkg = installed.get(item.packageId);
          const changed = pkg.version !== item.installedVersion;
          const findingCount = Number.isFinite(item.findingCount) ? item.findingCount : item.vulnerabilityIds?.length || item.findings?.length || 0;
          const needsRecheck = !!item.needsRecheck;
          return {
            ...item,
            installedVersion: pkg.version,
            plan: (changed || needsRecheck) && item.status !== 'updated' ? null : item.plan,
            status: item.status === 'updated' ? 'updated' : changed || needsRecheck ? 'unchecked' : item.status === 'updating' ? 'checked' : item.status,
            findingCount,
            findings: [],
            vulnerabilityIds: [],
          };
        });
      model.securityUpdateCheckpointAt = saved.saved_at * 1000;
      model.securityUpdateNotice = view.t('securityCheckpointRestored')(model.securityUpdatePlans.length);
      view.renderSecurityUpdates();
    } catch (error) {
      console.warn('No se pudo restaurar el progreso de actualizaciones de seguridad:', error);
    }
  },

  async runSecurityUpdates() {
    if (model.securityUpdateRunning) return;
    const resume = model.securityUpdateCheckpointAt > 0
      && Date.now() - model.securityUpdateCheckpointAt < 60 * 60 * 1000
      && model.securityUpdatePackageIds.length > 0;
    const reuseRecentAnalysis = !resume && model.report?.scanned_at
      && Date.now() - model.report.scanned_at * 1000 < 60 * 60 * 1000;
    model.securityUpdateRunning = true;
    model.securityUpdateStage = resume || reuseRecentAnalysis ? 'plan' : 'scan';
    model.securityUpdatePackage = null;
    model.securityUpdateError = null;
    if (!resume) {
      model.securityUpdatePlans = [];
      model.securityUpdatePackageIds = [];
      model.securityUpdateNotice = null;
    }
    view.renderSecurityUpdates();
    try {
      if (!resume) {
        if (!reuseRecentAnalysis) {
          const report = await window.__TAURI__.core.invoke('analyze_vulnerabilities');
          model.report = report;
        }
        model.securityUpdatePackageIds = await window.__TAURI__.core.invoke('get_vulnerable_package_ids');
        model.securityUpdatePlans = [];
        await this.saveSecurityUpdateCheckpoint();
      }
      const packageIds = model.securityUpdatePackageIds;
      const installed = new Map(model.packages.map(pkg => [pkg.id, pkg]));
      const candidates = packageIds.filter(id => installed.has(id));
      model.securityUpdateTotal = candidates.length;
      model.securityUpdateStage = 'plan';
      for (const [index, packageId] of candidates.entries()) {
        const existing = model.securityUpdatePlans.find(item => item.packageId === packageId);
        if (existing?.plan && existing.status !== 'unchecked') continue;
        const pkg = installed.get(packageId);
        model.securityUpdatePackage = pkg.name;
        model.securityUpdateIndex = index + 1;
        view.renderSecurityUpdates();
        try {
          const findings = await window.__TAURI__.core.invoke('get_latest_package_vulnerability_findings', { packageId });
          const plan = await window.__TAURI__.core.invoke('get_package_remediation_plan', {
            packageId,
            packageVersion: pkg.version,
            vulnerabilityIds: findings.map(finding => finding.vulnerability_id),
          });
          const item = { packageId, name: pkg.name, installedVersion: pkg.version, findings, findingCount: findings.length, vulnerabilityIds: findings.map(finding => finding.vulnerability_id), plan, status: 'checked' };
          if (existing) Object.assign(existing, item);
          else model.securityUpdatePlans.push(item);
        } catch (error) {
          const item = { packageId, name: pkg.name, installedVersion: pkg.version, findings: [], vulnerabilityIds: [], status: 'error', error: error instanceof Error ? error.message : String(error) };
          if (existing) Object.assign(existing, item);
          else model.securityUpdatePlans.push(item);
        }
        await this.saveSecurityUpdateCheckpoint();
        view.renderSecurityUpdates();
      }
      const eligible = model.securityUpdatePlans.filter(item => item.plan?.can_apply && item.status !== 'updated');
      if (!eligible.length) {
        const previouslyUpdated = model.securityUpdatePlans.filter(item => item.status === 'updated').length;
        model.securityUpdateNotice = previouslyUpdated
          ? view.t('securityComplete')(previouslyUpdated, model.securityUpdatePlans.filter(item => item.plan?.can_apply).length)
          : candidates.length ? view.t('securityNoEligible') : view.t('securityNoFindings');
        return;
      }
      const names = eligible.map(item => `${item.name} (${item.installedVersion} → ${item.plan.candidate_version})`).join('\n');
      model.securityUpdateStage = 'preview';
      model.securityUpdatePackage = view.t('securityPreparingBatch');
      model.securityUpdateIndex = 0;
      model.securityUpdateTotal = eligible.length;
      view.renderSecurityUpdates();
      const approvals = eligible.map(item => ({
        packageId: item.packageId,
        packageName: item.plan.package_name,
        candidateVersion: item.plan.candidate_version,
        installedVersion: item.plan.installed_version,
        coveredVulnerabilityIds: item.plan.covered_findings.map(finding => finding.vulnerability_id),
      }));
      const preview = await window.__TAURI__.core.invoke('get_security_update_batch_preview', { approvals });
      const pendingIds = new Set(preview.package_ids);
      const pendingNames = eligible.filter(item => pendingIds.has(item.packageId))
        .map(item => `${item.name} (${item.installedVersion} → ${item.plan.candidate_version})`).join('\n');
      const alreadyUpdated = eligible.filter(item => preview.already_current_package_ids.includes(item.packageId));
      const confirmText = pendingIds.size
        ? `${view.t('securityConfirm')(pendingIds.size, pendingNames)}\n\n${view.t('securityBatchSimulation')}\n${preview.simulation.length > 12_000 ? `${preview.simulation.slice(0, 12_000)}\n${view.t('securityBatchSimulationTruncated')}` : preview.simulation}`
        : view.t('securityBatchAlreadyCurrent');
      if (!window.confirm(confirmText)) return;
      model.securityUpdateStage = 'update';
      model.securityUpdateTotal = eligible.length;
      model.securityUpdatePackage = view.t('securityUpdatingBatch')(pendingIds.size);
      for (const item of eligible) item.status = pendingIds.has(item.packageId) ? 'updating' : 'updated';
      await this.saveSecurityUpdateCheckpoint();
      view.renderSecurityUpdates();
      let completedIds = new Set(alreadyUpdated.map(item => item.packageId));
      if (pendingIds.size) {
        const batchResult = await window.__TAURI__.core.invoke('execute_security_update_batch', {
          approvals,
          approvedSimulation: preview.simulation,
          approvedPackageIds: preview.package_ids,
        });
        completedIds = new Set([...completedIds, ...batchResult.completed_package_ids]);
        for (const item of eligible) {
          if (completedIds.has(item.packageId)) item.status = 'updated';
          else {
            item.status = 'error';
            item.error = (batchResult.output || view.t('remediationFailed')).slice(0, 500);
          }
        }
        if (batchResult.history_error) console.error('Falló el guardado del historial del lote:', batchResult.history_error);
      }
      for (const item of eligible.filter(item => completedIds.has(item.packageId))) {
        if (model.remediationItems.some(finding => finding.package_id === item.packageId)) {
          try {
            await window.__TAURI__.core.invoke('remove_remediation_package', { packageId: item.packageId });
            model.remediationItems = model.remediationItems.filter(finding => finding.package_id !== item.packageId);
          } catch (error) { console.error('No se pudo limpiar el paquete actualizado de Remediation:', error); }
        }
      }
      await this.saveSecurityUpdateCheckpoint();
      view.renderSecurityUpdates();
      await this.loadInventory();
      const completedItems = eligible.filter(item => item.status === 'updated');
      let vulnerabilityRefreshFailed = false;
      if (completedItems.length) {
        model.securityUpdateStage = 'refresh';
        model.securityUpdatePackage = view.t('securityRefreshingData');
        model.securityUpdateIndex = 0;
        model.securityUpdateTotal = completedItems.length;
        view.renderSecurityUpdates();
        const analyzed = await this.analyze();
        if (analyzed) {
          await this.loadFindings(1, model.vulnerabilityQuery);
          for (const item of completedItems) {
            try {
              const findings = await window.__TAURI__.core.invoke('get_latest_package_vulnerability_findings', { packageId: item.packageId });
              const liveIds = new Set(findings.map(finding => finding.vulnerability_id));
              const coveredIds = item.plan.covered_findings.map(finding => finding.vulnerability_id);
              item.remainingFindings = coveredIds.filter(id => liveIds.has(id)).length;
            } catch (error) {
              item.verificationError = error instanceof Error ? error.message : String(error);
            }
          }
        } else {
          vulnerabilityRefreshFailed = true;
        }
      }
      await this.loadRemediationQueue();
      model.securityUpdateNotice = `${view.t('securityComplete')(completedItems.length, eligible.length)}${vulnerabilityRefreshFailed ? ` ${view.t('securityRefreshFailed')}` : ''}`;
      await this.saveSecurityUpdateCheckpoint();
      this.loadRemediationHistory();
    } catch (error) {
      model.securityUpdateError = error instanceof Error ? error.message : String(error);
      console.error('Falló el proceso de actualizaciones de seguridad:', error);
    } finally {
      model.securityUpdateRunning = false;
      model.securityUpdateStage = '';
      model.securityUpdatePackage = null;
      view.renderSecurityUpdates();
      view.renderRemediation();
    }
  },

  setTab(tab) {
    if (tab === 'remediation' && model.platformInfo && !model.platformInfo.packageUpdates) return;
    if (tab === 'security-updates' && model.platformInfo && !model.platformInfo.packageUpdates) return;
    if (tab === 'cleanup' && model.platformInfo && !model.platformInfo.cleanup) return;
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
    view.el('nav-security-updates').addEventListener('click', () => this.setTab('security-updates'));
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
    view.el('run-security-updates').addEventListener('click', () => this.runSecurityUpdates());
    view.el('security-update-prev').addEventListener('click', () => { model.securityUpdatePage -= 1; view.renderSecurityUpdates(); });
    view.el('security-update-next').addEventListener('click', () => { model.securityUpdatePage += 1; view.renderSecurityUpdates(); });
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
    this.loadInventory().then(async () => {
      await this.loadFindings(1, model.vulnerabilityQuery);
      if (model.platformInfo?.packageUpdates) await this.restoreSecurityUpdateCheckpoint();
    });
    this.loadRemediationHistory();
    this.loadRemediationQueue();
  },
};
