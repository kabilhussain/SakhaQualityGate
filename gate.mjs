// Gate rules: decide pass / fail / incomplete from a scan result, and build the texts for the
// GitHub check run and the PR comment. Ported from the "Gate Rules" node of the n8n workflow;
// the rules can now be switched on and off per user in Settings.

export const MARKER = '<!-- sakha-quality-gate -->';
export const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const ICON = { critical: '🔴', high: '🟠', medium: '🟡', low: '⚪', info: '⚪' };

export const DEFAULT_RULES = { vulnerabilities: true, secrets: true, dependencies: true, minSeverity: 'high' };

export function ruleList(cfg = {}) {
  const c = { ...DEFAULT_RULES, ...cfg };
  const min = SEV_RANK[c.minSeverity] ?? 3;
  const label = { critical: 'critical', high: 'critical or high', medium: 'critical, high or medium' }[c.minSeverity] || 'critical or high';
  const atLeast = f => (SEV_RANK[f.severity] ?? 0) >= min;
  return [
    c.vulnerabilities && { key: 'vulnerabilities', name: `No new ${label} vulnerabilities`, test: f => f.category === 'vulnerability' && atLeast(f) },
    c.secrets && { key: 'secrets', name: 'No new secrets', test: f => f.category === 'secret' },
    c.dependencies && { key: 'dependencies', name: `No new ${label} dependency issues`, test: f => f.category === 'dependency' && atLeast(f) },
  ].filter(Boolean);
}

const esc = s => String(s || '').replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ').slice(0, 160);

// status: 'done' | 'failed'; result: scanPullRequest() output (or null)
export function evaluate({ status, error, result, rulesCfg, headSha, reportUrl }) {
  const r = result || {};
  const findings = r.findings || [];
  // With a base commit, only what the change added counts. Without one, everything counts.
  const scope = r.comparedWithBase ? findings.filter(f => f.isNew) : findings;
  const rules = ruleList(rulesCfg).map(x => ({ key: x.key, name: x.name, hits: scope.filter(x.test) }));
  const failedRules = rules.filter(x => x.hits.length);
  const toolErrors = [...(r.tools || []).filter(t => t.status === 'error'),
    ...(r.baseToolErrors || []).map(t => ({ tool: t + ' on the base commit', error: 'failed' }))];

  let conclusion, verdict, title;
  if (status !== 'done') { conclusion = 'neutral'; verdict = 'incomplete'; title = 'Scan could not run'; }
  else if (failedRules.length) { conclusion = 'failure'; verdict = 'fail'; title = `Failed: ${failedRules.reduce((n, x) => n + x.hits.length, 0)} blocking finding(s)`; }
  else if (toolErrors.length) { conclusion = 'neutral'; verdict = 'incomplete'; title = 'Incomplete: a tool did not run'; }
  else { conclusion = 'success'; verdict = 'pass'; title = scope.length ? `Passed (${scope.length} ${r.comparedWithBase ? 'new ' : ''}non-blocking finding(s))` : 'Passed'; }

  const headline = { success: '✅ Quality Gate passed', failure: '❌ Quality Gate failed', neutral: '⚠️ Quality Gate incomplete' }[conclusion];
  const lines = [];
  if (status !== 'done') lines.push(`The scan did not finish: ${esc(error) || 'unknown reason'}`);
  else {
    lines.push('| Rule | Result |', '|---|---|');
    for (const x of rules) lines.push(`| ${x.name} | ${x.hits.length ? '❌ ' + x.hits.length + ' found' : '✅'} |`);
    const c = r.counts || {};
    lines.push('', r.comparedWithBase
      ? `**${c.new || 0}** new, **${c.fixed || 0}** fixed, ${c.total || 0} in total on this branch. Only new findings count for the gate.`
      : `**${c.total || 0}** findings. There was no base commit to compare with, so all of them count.`);
    if (toolErrors.length) lines.push('', '**Tools that did not run:** ' + toolErrors.map(t => `${t.tool} (${esc(t.error)})`).join('; '));
  }
  if (reportUrl) lines.push('', `[Full report in Sakha Quality Gate](${reportUrl})`);
  const summary = lines.join('\n');

  const sorted = [...scope].sort((a, b) => (SEV_RANK[b.severity] - SEV_RANK[a.severity]) || String(a.file).localeCompare(String(b.file)));
  const table = (list, max) => {
    if (!list.length) return '';
    const rows = list.slice(0, max).map(f => {
      const where = f.category === 'dependency' ? [f.package, f.installed].filter(Boolean).join(' ') + (f.fixedIn ? ' → ' + f.fixedIn : '') : `${f.file || ''}${f.line ? ':' + f.line : ''}`;
      return `| ${ICON[f.severity] || ''} ${f.severity} | ${f.category} | \`${esc(where)}\` | ${esc(f.message)} | ${(f.tools || []).join(', ')} |`;
    });
    return ['| Severity | Type | Where | Problem | Found by |', '|---|---|---|---|---|', ...rows,
      list.length > max ? `\n…and ${list.length - max} more.` : ''].join('\n');
  };
  const blocking = failedRules.flatMap(x => x.hits).sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
  const toolLine = (r.tools || []).filter(t => t.status !== 'skipped').map(t => `${t.tool}: ${t.status === 'ok' ? t.findings : 'error'}`).join(' · ');

  const text = [sorted.length ? `### ${r.comparedWithBase ? 'New findings' : 'Findings'}\n\n` + table(sorted, 150) : '',
    toolLine ? `\nTools: ${toolLine}. Scan time ${r.durationSec || 0}s.` : ''].join('\n').slice(0, 60000);

  const comment = [MARKER, `## ${headline}`, '', summary,
    blocking.length ? '\n### Blocking findings\n\n' + table(blocking, 20) : '',
    toolLine ? `\n<sub>Commit ${String(headSha || r.headSha || '').slice(0, 8)} · ${toolLine} · ${r.durationSec || 0}s · full list in the Quality Gate check</sub>` : '',
  ].join('\n').slice(0, 60000);

  return {
    conclusion, verdict, title, summary, text, comment,
    rules: rules.map(x => ({ key: x.key, name: x.name, hits: x.hits.length })),
    toolErrors: toolErrors.map(t => ({ tool: t.tool, error: t.error || '' })),
  };
}
