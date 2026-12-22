// Read-only views of the resources the caller can already see. Values go through h as text.
import { at, keyOf, own, short } from './forms.js';

const empty = (h) => h('p', { class: 'dim' }, 'Nothing reported yet.');
const table = (h, title, headings, rows) => h('table', { class: 'records', 'aria-label': title },
  h('thead', {}, h('tr', {}, headings.map((name) => h('th', { scope: 'col' }, name)))),
  h('tbody', {}, rows.map((row) => h('tr', {}, row.map((cell) => h('td', {}, cell))))));

export function packagesView({ h, packages, releases }) {
  if (!packages.length && !releases.length) return h('p', { class: 'dim' }, 'No packages or releases in view.');
  const link = (resource, label) =>
    h('a', { href: '#/' + keyOf(resource).split('/').map(encodeURIComponent).join('/') }, label);
  // A Package is stored as NAME-VERSION. A Release requests a range, but status.version
  // names the one installed. Keep references to packages outside this caller's view.
  const byName = new Map();
  const entries = packages.map((pkg) => {
    const { name, annotations } = pkg.metadata;
    const version = pkg.spec?.version;
    const repo = annotations?.['kith.dev/repository']?.split('@')[0];
    const label = version && name.endsWith('-' + version) ? name.slice(0, -version.length - 1) : name;
    const entry = { pkg, label, version, repo, uses: [] };
    byName.set(name, entry);
    return entry;
  });
  for (const release of releases) {
    const ref = release.spec?.package;
    const version = release.status?.version;
    const found = version && byName.get(ref?.name + '-' + version);
    if (ref && found && found.version === version && found.repo === ref.repo) found.uses.push(release);
    else entries.push({ label: ref?.name ?? 'Unknown', version, repo: ref?.repo, uses: [release] });
  }
  const rows = entries.flatMap(({ pkg, label, version, repo, uses }) => {
    const name = repo ? repo + '/' + label : label;
    const source = () => pkg ? link(pkg, name) : [name, h('span', { class: 'dim' }, ' (unlisted)')];
    const row = (release) => [source(), version ?? '—', release ? link(release,
      [release.metadata.namespace, release.metadata.name].filter(Boolean).join('/')) : '—',
      release ? release.status?.state ?? 'Nothing reported yet' : '—'];
    return uses.length ? uses.map((release) => row(release)) : [row()];
  });
  return table(h, 'Packages and releases', ['Package', 'Version', 'Release', 'State'], rows);
}

export function versionsView({ h, release }) {
  const history = release?.status?.history;
  if (!Array.isArray(history) || !history.length) return empty(h);
  const rows = history.slice().reverse().map((item, index) => {
    const at = new Date(item.at * 1000);
    const current = index === 0 && item.version === release.status.version;
    return [[item.version, current && h('strong', {}, ' current')], String(item.revision ?? '—'),
      Number.isFinite(at.getTime()) ? h('time', { datetime: at.toISOString() }, at.toLocaleString()) : '—'];
  });
  return table(h, 'Installed versions', ['Version', 'Revision', 'Installed'], rows);
}

export function rolloutView({ h, plan }) {
  const status = plan?.status;
  const rows = Object.entries(status?.nodes ?? {}).sort(([a], [b]) => a.localeCompare(b));
  return h('div', {}, status?.phase && h('p', {}, 'Phase ', h('strong', {}, status.phase)),
    rows.length ? table(h, 'Rollout by node', ['Node', 'State'], rows) : empty(h));
}

// The panels a ConfigMap labelled so adds to the Overview: a package brings one with what it
// installs, and anybody else applies one. Its `data` is text: `title`, `kind`, and `columns`, a line
// for each, `Heading = path.in.the.resource`.
const PANEL = 'kith.dev/panel';
const PANELS = 24;
const PANEL_COLUMNS = 8;
const PANEL_ROWS = 50;
const HEADING = 60;

/** One panel: the resources of its own namespace (and those of a kind in none). */
function panelView({ h, resources, panel }) {
  const { name, namespace } = panel.metadata;
  const data = panel.spec?.data;
  const [title, kind, columns] = ['title', 'kind', 'columns'].map((key) => own(data, key) ?? '');
  const heading = short(title || name, HEADING);
  const lines = columns.slice(0, 4096).split('\n').map((line) => {
    const cut = line.indexOf('=');
    return [line.slice(0, Math.max(cut, 0)).trim(), line.slice(cut + 1).trim()];
  });
  const wanted = lines.filter(([label, path]) => label && path).slice(0, PANEL_COLUMNS);
  const here = (r) => r.kind === kind && (!r.metadata.namespace || r.metadata.namespace === namespace);
  const found = kind === 'Secret' ? [] : resources.filter(here);
  const cell = (value) => value == null ? '—' : short(value);
  const rows = found.slice(0, PANEL_ROWS).map((r) => [
    h('a', { href: '#/' + keyOf(r).split('/').map(encodeURIComponent).join('/') }, r.metadata.name),
    ...wanted.map(([, path]) => cell(at(r, path)))]);
  const left = found.length - rows.length;
  return h('section', { class: 'panel', 'aria-label': heading },
    h('h2', {}, heading, ' ', h('span', { class: 'dim' }, namespace)),
    kind === 'Secret' ? h('p', { class: 'dim' }, 'A panel does not show Secrets.')
      : rows.length ? table(h, heading, ['Name', ...wanted.map(([label]) => short(label, HEADING))], rows)
        : h('p', { class: 'dim' }, kind ? `No ${short(kind, HEADING)} here yet.` : 'It names no kind.'),
    left > 0 && h('p', { class: 'dim' }, `and ${left} more`));
}

/** The panels of what the caller sees, by name. A Secret's values are not put on a screen that nobody
 *  opened one on. What is wrong with one is said in its own place: it takes no other down. */
export function panelsView({ h, resources }) {
  const panels = resources.filter((r) => r.kind === 'ConfigMap' && own(r.metadata.labels, PANEL) === 'true');
  panels.sort((a, b) => keyOf(a).localeCompare(keyOf(b)));
  const views = panels.slice(0, PANELS).map((panel) => {
    try {
      return panelView({ h, resources, panel });
    } catch (error) {
      return h('section', { class: 'panel' }, h('h2', {}, short(keyOf(panel))),
        h('p', { class: 'warning' }, `This panel cannot be shown: ${short(String(error?.message ?? error))}`));
    }
  });
  if (panels.length > PANELS) views.push(h('p', { class: 'dim' }, `and ${panels.length - PANELS} more panels`));
  return views;
}

/** The parts of the Overview to show, in order: those `layout` (words of text) names of `parts`, and
 *  all of them as they come where it names none. */
export function overviewParts(layout, parts) {
  const named = [...new Set((layout ?? '').split(/[\s,]+/))].filter((part) => parts.includes(part));
  return named.length ? named : parts;
}
