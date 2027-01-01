// What a form needs from a kind's JSON Schema, as plain functions: no DOM here, so that
// `node test.mjs` can run them over every kind's schema.

/** The value and Show button of one Secret data row. A password input drops
 * line breaks, so a multiline value lives in an editor only while shown. */
export function secretValue(h, label, value, change) {
  let shown = false;
  const multiline = /[\r\n]/.test(value ?? '');
  const field = () => h(multiline && shown ? 'textarea' : 'input', {
    'aria-label': label, autocomplete: 'off', spellcheck: 'false', readOnly: !change || (multiline && !shown),
    type: !shown ? 'password' : multiline ? null : 'text',
    value: multiline && !shown ? '' : (value ?? ''),
    placeholder: multiline && !shown ? '••••••' : null,
    oninput: () => { value = input.value; change?.(value); },
  });
  let input = field();
  const toggle = h('button', { type: 'button', class: 'small', onclick: () => {
    shown = !shown;
    if (multiline) {
      const next = field();
      input.replaceWith(next);
      input = next;
    } else input.type = shown ? 'text' : 'password';
    toggle.textContent = shown ? 'Hide' : 'Show';
    toggle.setAttribute('aria-label', toggle.textContent + ' ' + label);
  }, 'aria-label': 'Show ' + label }, 'Show');
  return [input, toggle];
}

/** `schema` with its `$ref` followed and "or null" taken off: `{ schema, nullable }`. */
export function resolve(schema, root) {
  let nullable = false;
  // (A bound, not a parser: a schema that refers to itself in a circle ends as it is.)
  for (let hops = 0; hops < 16; hops++) {
    if (schema === true || schema == null) return { schema: {}, nullable };
    if (schema.$ref) {
      const { $ref, ...said } = schema;
      const name = $ref.replace(/^#\/\$defs\//, '');
      schema = { ...(own(root?.$defs, name) ?? {}), ...said };
      continue;
    }
    const either = schema.anyOf ?? schema.oneOf;
    if (either) {
      const real = either.filter((one) => one.type !== 'null');
      nullable ||= real.length < either.length;
      if (real.length !== 1) break;
      const { anyOf, oneOf, ...said } = schema;
      schema = { ...real[0], ...said };
      continue;
    }
    if (Array.isArray(schema.type)) {
      const real = schema.type.filter((type) => type !== 'null');
      nullable ||= real.length < schema.type.length;
      schema = { ...schema, type: real.length === 1 ? real[0] : real };
    }
    break;
  }
  return { schema, nullable };
}

/**
 * How to draw `schema`: `{ kind, schema }` where kind is one of
 * const, enum, boolean, number, string, object, map, array, or raw (JSON in a box: what
 * the form does not draw, such as a choice between shapes).
 */
export function shape(schema, root) {
  const { schema: s } = resolve(schema, root);
  const either = s.anyOf ?? s.oneOf;
  // A choice between fixed words is an enum, however it is spelled.
  if (either?.every((one) => one.const !== undefined || one.enum)) {
    return { kind: 'enum', schema: { ...s, enum: either.flatMap((one) => one.enum ?? [one.const]) } };
  }
  // A number or a name (a port): typed as text, kept a number when it is one.
  const scalar = (one) => ['string', 'integer'].includes(resolve(one, root).schema.type);
  if (either?.length === 2 && either.every(scalar)) return { kind: 'string', schema: { ...s, type: 'string', orNumber: true } };
  const kind =
    either ? 'raw'
    : s.const !== undefined ? 'const'
    : s.enum ? 'enum'
    : s.type === 'boolean' ? 'boolean'
    : s.type === 'integer' || s.type === 'number' ? 'number'
    : s.type === 'string' ? 'string'
    : s.type === 'array' && s.items ? 'array'
    : s.properties ? 'object'
    : s.type === 'object' && s.additionalProperties && s.additionalProperties !== true ? 'map'
    : 'raw';
  return { kind, schema: s };
}

const empty = (value) => value === '' || value === null
  || (typeof value === 'object' && (Array.isArray(value) ? value : Object.keys(value)).length === 0);

/**
 * `value` without what was left empty: no `undefined`, `null`, `''`, `{}` or `[]` inside it,
 * except where `base` (what was there before, if anything) has that same emptiness: a
 * `rules: []` or `emptyDir: {}` somebody wrote means something, and stays.
 */
export function prune(value, base) {
  if (value === undefined) return undefined;
  const same = (now) => (base !== undefined && empty(base) && JSON.stringify(base) === JSON.stringify(now) ? now : undefined);
  if (empty(value)) return same(value);
  if (Array.isArray(value)) {
    const kept = value.map((item, i) => prune(item, base?.[i])).filter((item) => item !== undefined);
    return kept.length ? kept : same([]);
  }
  if (typeof value === 'object') {
    const kept = Object.entries(value).map(([key, item]) => [key, prune(item, own(base, key))]);
    const said = kept.filter(([, item]) => item !== undefined);
    return said.length ? Object.fromEntries(said) : same({});
  }
  return value;
}

/** What is wrong with each row of a map's `entries` (`[name, value]` pairs): an error, or null where it is fine. */
export function entriesCheck(entries) {
  const seen = new Map();
  entries.forEach(([name]) => seen.set(name, (seen.get(name) ?? 0) + 1));
  return entries.map(([name]) =>
    name === '' ? 'Name it, or remove the row: a row without a name is not written.'
    : seen.get(name) > 1 ? `“${name}” is named twice: only one row can be written.`
    : null);
}

/** A resource as one writes it: no status, no revision. */
export function written(resource) {
  const { status, metadata = {}, ...rest } = resource;
  const { revision, ...meta } = metadata;
  return { ...rest, metadata: meta };
}

/** The resource a form's `doc` stands for: pruned (see [`prune`]; `base` is the resource as it was), but always with its metadata. */
export function resourceOf(doc, base) {
  const { apiVersion, kind, metadata } = doc;
  const spec = prune(doc.spec, base?.spec);
  return { apiVersion, kind, metadata: prune(metadata, base?.metadata) ?? {}, ...(spec === undefined ? {} : { spec }) };
}

/** A new resource of `kind` (an entry of `/v1/schemas`), with nothing said yet. */
export function blank(kind) {
  const metadata = kind.namespaced ? { name: '', namespace: 'default' } : { name: '' };
  return { apiVersion: kind.apiVersion, kind: kind.kind, metadata, spec: {} };
}

/** `Kind/namespace/name`, as the API names a resource. */
export function keyOf(resource) {
  const { name, namespace } = resource.metadata ?? {};
  return [resource.kind, namespace, name].filter((part) => part != null && part !== '').join('/');
}

/** The resources in key order, as kithd's store keeps them (and so as its whole list comes). */
function inKeyOrder(resources) {
  const key = (resource) => keyOf(resource);
  return resources.slice().sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
}

/** The resources a watch's `delta` (`{resources, deleted}`) changes: each changed one replaces
 *  its key's, or is added; each deleted key is taken out. Other resources stay as they were. */
export function merged(resources, delta) {
  const byKey = new Map(resources.map((resource) => [keyOf(resource), resource]));
  for (const resource of delta.resources) byKey.set(keyOf(resource), resource);
  for (const key of delta.deleted) byKey.delete(key);
  return inKeyOrder([...byKey.values()]);
}

/** The list with an apply's answer (`resource`) in place of its key's. Not when the list holds a
 *  revision at least as new, nor when the watch reported the key after the request was sent (`sent`,
 *  the generation then, null in poll mode): as gone (`gone`: key → the generation it was reported at), or
 *  as there (`seen`: the list's own copy → the same). A key deleted and made again starts at revision 1, so
 *  the revisions alone cannot say which of the two is the later one; the watch settles it. */
export function absorbed(resources, resource, { sent, gone, seen }) {
  const key = keyOf(resource);
  if ((gone.get(key) ?? -1) > (sent ?? -1)) return resources;
  const held = resources.find((other) => keyOf(other) === key);
  if (held && (seen?.get(held) ?? -1) > (sent ?? -1)) return resources;
  if (held && held.metadata.revision >= resource.metadata.revision) return resources;
  return inKeyOrder([...resources.filter((other) => keyOf(other) !== key), resource]);
}

/** The list without `key`, which a delete sent at generation `sent` took away: as it is when the watch
 *  has reported the key there since (`seen`, see [`absorbed`]), for it may have been made again. */
export function removed(resources, key, { sent, seen }) {
  const held = resources.find((resource) => keyOf(resource) === key);
  if (!held || (seen.get(held) ?? -1) > (sent ?? -1)) return resources;
  return resources.filter((resource) => resource !== held);
}

/** The keys of `before` that `after` lacks: what a whole list took away. */
export function vanished(before, after) {
  const now = new Set(after.map((resource) => keyOf(resource)));
  return before.map((resource) => keyOf(resource)).filter((key) => !now.has(key));
}

/** The watch's question for changes since generation `after`: with the instance kithd gave (so a
 *  restarted kithd answers whole), and `delta=1` unless the answer must be whole: that one is
 *  answered at once (`wait=0`), for it is asked to settle what this page holds, not to learn of a change. */
export function question(after, instance, whole) {
  const parts = [`after=${after}`];
  if (instance != null) parts.push(`instance=${instance}`);
  parts.push(whole ? 'wait=0' : 'delta=1');
  return `?${parts.join('&')}`;
}

/** Records that the watch reported `key` gone at generation `at`. At most 1000 are kept: the oldest go. */
export function remembered(gone, key, at) {
  gone.delete(key);
  gone.set(key, at);
  while (gone.size > 1000) gone.delete(gone.keys().next().value);
}

/** What is at a dotted `path` of `value` (`spec.map`), or undefined. */
export function at(value, path) {
  const steps = path.length > PATH_LETTERS ? [] : path.split('.');
  if (!steps.length || steps.length > PATH_STEPS) return undefined;
  return steps.reduce(own, value);
}
const PATH_LETTERS = 256;
const PATH_STEPS = 16;

/** What `value` itself has under `key`, a name somebody else wrote: never what every object has
 *  (`constructor`, `__proto__`). */
export function own(value, key) {
  return value != null && typeof value === 'object' && Object.hasOwn(value, key) ? value[key] : undefined;
}

/** `value` as text of at most `most` letters. A big one is not written out first to be cut. */
export function short(value, most = 200) {
  let left = most;
  const say = (text) => {
    left -= text.length;
    return text;
  };
  const write = (inner) => {
    if (typeof inner === 'string') return say(JSON.stringify(inner.slice(0, left)));
    if (inner === null || typeof inner !== 'object') return say(String(inner));
    const list = Array.isArray(inner);
    let text = say(list ? '[' : '{');
    for (const key of Object.keys(inner)) {
      if (left <= 0) return text;
      if (text.length > 1) text += say(',');
      if (!list) text += say(JSON.stringify(key.slice(0, left)) + ':');
      if (left > 0) text += write(inner[key]);
    }
    return text + say(list ? ']' : '}');
  };
  const text = typeof value === 'string' ? value : write(value);
  return text.length > most ? text.slice(0, most) + '…' : text;
}

const firstLine = (text) => String(text).split('\n')[0];

/** How far an image pull is, as a container's `pull` says it: "pulling 3 of 7 layers, 12 of 40 MB". */
export function pullText(pull) {
  if (!pull || ![pull.layers, pull.layersTotal, pull.bytes, pull.bytesTotal].every(Number.isInteger)) return '';
  const [unit, size] = [['GB', 1e9], ['MB', 1e6], ['KB', 1e3]].find(([, size]) => pull.bytesTotal >= size) ?? ['B', 1];
  const show = (n) => (n / size >= 10 || size === 1 ? Math.round(n / size) : (n / size).toFixed(1));
  return `pulling ${pull.layers} of ${pull.layersTotal} layers, ${show(pull.bytes)} of ${show(pull.bytesTotal)} ${unit}`;
}

export function unconfirmed(resource) {
  return resource.kind === 'Node' && resource.status?.accessUnconfirmed === true;
}

/** A resource's status in a few words, as `kith get` says it. */
export function summary(resource) {
  const line = statusLine(resource);
  if (!unconfirmed(resource)) return line;
  return (line ? line + ', ' : '') + 'node reports unconfirmed access';
}

function statusLine(resource) {
  const status = resource.status;
  if (!status || typeof status !== 'object') return '';
  if (resource.kind === 'Cluster') return clusterLine(status);
  if (Number.isInteger(status.ready) && Number.isInteger(status.replicas)) {
    const units = status.containers ?? [];
    // A pull that goes on is the news; a message beside it is from before.
    const pull = units.map((unit) => pullText(unit.pull)).find(Boolean);
    const why = pull ?? firstLine(units.map((unit) => unit.message).find(Boolean) ?? '');
    return `${status.ready}/${status.replicas} ready${why ? `: ${why}` : ''}`;
  }
  if (resource.kind === 'UpdatePlan' && typeof status.phase === 'string') {
    const phase = firstLine(status.phase).replace(/\p{Cc}/gu, '');
    const reason = firstLine(status.reason ?? '').replace(/\p{Cc}/gu, '');
    return reason ? `${phase}: ${reason}` : phase;
  }
  const state = status.state ?? status.controller?.state;
  const message = status.message ?? status.controller?.message;
  if (state && message && state !== 'succeeded') return `${state}: ${firstLine(message)}`;
  if (state && status.address) return `${state} at ${status.address}`;
  return state ?? status.address ?? '';
}

/** What a Cluster says: every copy of the CA's key that may have left, and each admin key where there are several. */
function clusterLine(status) {
  const said = [];
  const copies = Array.isArray(status.caCopies) ? status.caCopies : [];
  const last = copies.at(-1);
  if (last) {
    const at = new Date(Number(last.at) * 1000).toISOString().slice(0, 16).replace('T', ' ');
    const many = copies.length === 1 ? "a copy of the CA's key may have left" : `${copies.length} copies of the CA's key may have left, the last`;
    said.push(`${many} ${last.node} at ${at} UTC for recipient ${last.recipient}`);
  }
  const keys = Object.keys(status.adminKeys ?? {});
  if (keys.length > 1) said.push(`${keys.length} admin keys: ${keys.join(', ')}`);
  return said.join('; ');
}

/** How a resource is doing, for its lamp: ok, wait, bad or none. */
export function health(resource) {
  const status = resource.status;
  if (!status || typeof status !== 'object') return 'none';
  if (resource.kind === 'UpdatePlan') {
    const phase = status.phase;
    if (phase === 'Done') return 'ok';
    if (phase === 'Paused') {
      // An explicit pause can retain failed nodes outside the current selector.
      return !resource.spec?.paused && Object.values(status.nodes ?? {}).includes('failed') ? 'bad' : 'wait';
    }
    return phase === 'Waiting' || phase === 'Draining' || phase === 'Progressing' ? 'wait' : 'none';
  }
  const state = String(status.state ?? status.controller?.state ?? '');
  if (/error|fail|refused|unreachable/.test(state)) return 'bad';
  if (unconfirmed(resource)) return 'wait';
  if (Number.isInteger(status.ready) && Number.isInteger(status.replicas)) {
    return status.ready >= status.replicas ? 'ok' : 'wait';
  }
  if (/order|pending|partial|running|wait/.test(state)) return 'wait';
  return state ? 'ok' : 'none';
}

/** The lamps of a resource that runs things: one `{ state }` per replica, ok, wait or bad. */
export function lamps(resource) {
  const units = resource.status?.containers;
  if (!Array.isArray(units)) return [];
  return units.map((unit) => ({
    state: unit.ready ? 'ok' : /fail|error|crash|exit/.test(String(unit.state)) ? 'bad' : 'wait',
  }));
}

/** A unified diff as lines with what each is: add, del, hunk, head or same. */
export function diffLines(diff) {
  const what = (line) =>
    line.startsWith('+++') || line.startsWith('---') ? 'head'
    : line.startsWith('@@') ? 'hunk'
    : line.startsWith('+') ? 'add'
    : line.startsWith('-') ? 'del'
    : 'same';
  return diff.replace(/\n$/, '').split('\n').map((text) => ({ text, what: what(text) }));
}

/** The image a container of a Workload runs: its spec's, by the container's name (the first when no name is given). */
export function imageOf(resource, unit) {
  const containers = resource.spec?.template?.containers ?? [];
  return (containers.find((container) => container.name === unit) ?? containers[0])?.image ?? '';
}

/** The Scan button of a container: asks GET /v1/scan/NODE for the image, and shows each package OSV has ids for. */
export function scanPane({ h, api, node, image }) {
  const out = h('div', { class: 'scan', 'aria-live': 'polite' });
  const run = async () => {
    const [who, ref] = [node(), image()];
    out.replaceChildren(h('p', { class: 'dim' }, `Scanning ${ref} on ${who}…`));
    try {
      const got = await api('GET', `scan/${encodeURIComponent(who)}?image=${encodeURIComponent(ref)}`);
      out.replaceChildren(
        h('p', { class: 'dim' }, `${got.packages} packages, ${got.vulnerable.length} with OSV ids${got.skipped ? `, ${got.skipped} not read` : ''}${got.incomplete ? ', OSV did not answer for all' : ''}`),
        h('table', {},
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Package'), h('th', { scope: 'col' }, 'Version'), h('th', { scope: 'col' }, 'OSV ids'))),
          h('tbody', {}, got.vulnerable.map((hit) => h('tr', {}, h('td', {}, hit.name), h('td', {}, hit.version), h('td', {}, hit.ids.join(' ')))))),
      );
    } catch (error) {
      out.replaceChildren(h('p', { class: 'bad' }, error.message));
    }
  };
  return h('div', { class: 'scan-box' }, h('button', { type: 'button', class: 'small', onclick: run }, 'Scan'), out);
}
