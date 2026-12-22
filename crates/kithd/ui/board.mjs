// node board.mjs exercises app.js through its first watch response and resizes.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

function board_draws_without_error(page, count) {
  assert.equal(page.link.className, 'link ok', page.link.textContent);
  assert.equal(page.dash.hidden, false, 'the dashboard containing Pulse must be visible');
  assert.match(page.updated.textContent, /^updated /);
  const summary = count === 0 ? 'no nodes or replicas to show' :
    count + ' of ' + count + ' nodes up, 2 of 3 replicas ready';
  assert.equal(page['pulse-said'].textContent, summary);
}

function pulse_viewbox_matches_width(pulse, width, height) {
  assert.equal(pulse.attrs.viewBox, '0 0 ' + width + ' ' + height);
  assert.equal(pulse.attrs.height, String(height));
}

function pulse_draws_a_circle_per_node(pulse, count, capacity) {
  const nodes = pulse.children.filter((child) => child.attrs.class === 'node ok');
  assert.equal(nodes.length, Math.min(capacity, count));
  for (const [i, node] of nodes.entries()) {
    const dot = node.children.find((child) => child.tag === 'circle' && child.attrs.class === 'core');
    assert.ok(dot && +dot.attrs.cx > 0 && +dot.attrs.cx < pulse.clientWidth);
    assert.ok(+dot.attrs.cy > 0 && +dot.attrs.cy < +pulse.attrs.height);
    assert.ok(node.children.some((child) => child.tag === 'text' && child.children[0] === 'node' + i));
  }
  const lamps = pulse.children.flatMap((child) => child.children)
    .filter((child) => child.tag === 'circle' && child.attrs.class.startsWith('lamp '));
  assert.equal(lamps.length, count === 0 ? 0 : 3);
  assert.equal(lamps.filter((lamp) => lamp.attrs.class === 'lamp ok').length, count === 0 ? 0 : 2);
  const extra = pulse.children.filter((child) => child.tag === 'text');
  if (extra.length) {
    const hub = pulse.children.find((child) => child.attrs.class === 'hub');
    const label = extra[0].attrs;
    assert.ok(+label.x <= +hub.attrs.cx && +label.y > +hub.attrs.cy, 'keep the count under the hub, clear of node names');
    assert.equal(label['text-anchor'] ?? 'start', 'start');
    // This DOM has no text metrics. Reserve one em per character of these
    // ASCII labels at the Pulse font size and compare the actual baselines.
    const em = 13;
    const right = +label.x + extra[0].children[0].length * em;
    for (const node of nodes) {
      const name = node.children.find((child) => child.tag === 'text' && child.attrs.class === 'name');
      assert.equal(name.attrs['text-anchor'], 'middle');
      const left = +name.attrs.x - name.children[0].length * em / 2;
      assert.ok(Math.abs(+name.attrs.y - +label.y) >= em || left > right,
        `overflow count overlaps ${name.children[0]} at ${pulse.clientWidth}px`);
    }
  }
  assert.deepEqual(extra.map((label) => label.children[0]), count > capacity ? ['+' + (count - capacity) + ' nodes'] : []);
}

// Record the actual element tree and attributes. Use the ids in the served page,
// so a misspelled id cannot succeed by creating a new element in the test.
class Element {
  constructor(tag) { this.tag = tag; }
  attrs = {};
  children = [];
  style = { setProperty() {} };
  setAttribute(key, value) { this.attrs[key] = String(value); }
  removeAttribute(key) { delete this.attrs[key]; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  addEventListener() {}
  querySelector() { return null; }
}

// The scroll handlers app.js registers on the window, in order.
const scrolls = [];

async function board(count, hash = '#/') {
  const html = readFileSync(new URL('index.html', import.meta.url), 'utf8');
  const page = Object.fromEntries(Array.from(html.matchAll(/<(\w+)[^>]*\sid="([^"]+)"/g),
    ([, tag, id]) => [id, new Element(tag)]));
  page.pulse.clientWidth = 390;
  const panel = new Element('div');
  scrolls.length = 0;
  globalThis.document = {
    createElement: (tag) => new Element(tag),
    createElementNS: (_, tag) => new Element(tag),
    getElementById: (id) => page[id],
    querySelector: (selector) => selector === '.board' ? panel : null,
    documentElement: { scrollHeight: 800 },
  };
  globalThis.scrollY = 0;
  globalThis.innerHeight = 800;
  globalThis.window = {
    addEventListener(type, handler) { if (type === 'scroll') scrolls.push(handler); },
    clearTimeout,
  };
  globalThis.location = { hash };
  globalThis.matchMedia = () => ({ matches: true });
  globalThis.ResizeObserver = class {
    constructor(draw) { this.draw = draw; }
    observe(el) { el.resize = this.draw; }
  };
  const resources = Array.from({ length: count }, (_, i) =>
    ({ kind: 'Node', metadata: { name: 'node' + i }, spec: {}, status: { state: 'ready' } }));
  if (count) {
    for (const [name, ready] of [['web', [true, false]], ['db', [true]]]) {
      resources.push({ kind: 'Workload', metadata: { name }, spec: {},
        status: { containers: ready.map((ready) => ({ ready })) } });
    }
  }
  let polling = false;
  globalThis.fetch = async (url) => {
    // Leave the independent history requests outstanding while testing the live board.
    if (url.startsWith('../v1/metrics?') || url.startsWith('../v1/audit?')) return new Promise(() => {});
    // (Once drawn, the next question asks for what changed: this one is left outstanding.)
    if (url === '../v1/watch?after=1&delta=1') {
      polling = true;
      return new Promise(() => {});
    }
    const result = {
      '../v1/watch': { generation: 1, resources },
      '../v1/schemas': { kinds: [{ kind: 'Node', columns: [], may: ['list'] }], caller: 'test' },
      '../v1/lock': {},
    }[url];
    assert.ok(result, 'unexpected fetch ' + url);
    return { ok: true, text: async () => JSON.stringify(result) };
  };
  await import('./app.js?nodes=' + count);
  await new Promise(setImmediate);
  assert.ok(polling, 'the board did not finish its first draw');
  return page;
}

for (const count of [0, 3, 9]) {
  const page = await board(count);
  board_draws_without_error(page, count);
  pulse_viewbox_matches_width(page.pulse, 390, count ? 206 : 178);
  for (const [width, capacity] of [[390, 5], [760, 4], [1440, 8]]) {
    page.pulse.clientWidth = width;
    page.pulse.resize();
    board_draws_without_error(page, count);
    pulse_viewbox_matches_width(page.pulse, width, width >= 760 ? 150 : count ? 206 : 178);
    pulse_draws_a_circle_per_node(page.pulse, count, capacity);
  }
}

// A long list is drawn 200 rows at a time: the next 200 when its box is scrolled near its end,
// and never more rows than there are (260 nodes: 200, then all 260).
{
  // (The Node list is the table's kind: the page at #/Node.)
  const page = await board(260, '#/Node');
  const box = new Element('div');
  page.table.parentElement = box;
  const rows = () => page.table.children.find((child) => child.tag === 'tbody').children.length;
  assert.equal(rows(), 200);
  Object.assign(box, { scrollHeight: 0, clientHeight: 0, scrollTop: 0 });
  scrolls[0]();
  assert.equal(rows(), 200, 'a hidden list must not add rows when another view scrolls');
  Object.assign(box, { scrollHeight: 1000, clientHeight: 500, scrollTop: 100 });
  scrolls[0]();
  assert.equal(rows(), 200, 'not near the end: no more rows');
  box.scrollTop = 490;
  scrolls[0]();
  assert.equal(rows(), 260, 'near the end: the rest of the nodes');
  assert.equal(page.table.children.some((child) => child.tag === 'caption'), false, 'all shown: no step to say');
  scrolls[0]();
  assert.equal(rows(), 260);
}
