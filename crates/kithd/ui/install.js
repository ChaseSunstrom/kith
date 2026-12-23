// The Install part of the board: the steps of bringing another machine in, as stops on a
// rail: a join token, netboot, a new recovery key. Each is one of `kith`'s calls (`kith node
// token`, `kith node netboot`, `kith node recovery`), asked first, and what a call shows once
// (the token, the key) is shown in a dialog and kept by nothing once it is closed: not the
// page's storage, not its address, not a variable that outlives the dialog.
//
// What is drawn is kithd's text and the operator's own: text nodes only, as the board does.
//
// It also holds the Add a peer dialog (`kith peer add`, from the RemotePeer list): the one place
// the page shows a private key, as a QR code (./qr.js) and as text, once.
import { draw as drawCode, qr } from './qr.js';

/**
 * Is this a `host:port` a machine can be sent to: an IPv4 or a bracketed IPv6 address, or a
 * DNS name (letters, digits, `-` and `.`), and a port of 1 to 65535? An address is a node's own
 * word for itself, and the token goes where it says: nothing else is let into the block.
 */
export function reachable(address) {
  const match = /^(?:(\[[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*\])|([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)):([0-9]{1,5})$/.exec(String(address));
  return Boolean(match) && Number(match[3]) >= 1 && Number(match[3]) <= 65535;
}

/**
 * The `join:` block of kith-install.yaml for a token: what the website's installer page writes.
 * An address that is not `host:port` is written as the placeholder ADDRESS:PORT, to be filled in.
 */
export function joinBlock(address, token) {
  return `join:\n  address: ${JSON.stringify(reachable(address) ? address : 'ADDRESS:PORT')}\n  token: ${JSON.stringify(token)}\n`;
}

/** How long is left of netboot, said: "28 minutes", "40 seconds". */
export function minutesLeft(seconds) {
  if (seconds < 90) return `${seconds} seconds`;
  const minutes = Math.round(seconds / 60);
  return `${minutes} minutes`;
}

/** The cards asked for, as the call takes them: commas between, nothing else. */
export function cards(text) {
  return text.split(/[\s,]+/).filter(Boolean).join(',');
}

export function installPart({ $, h, api, ask, toast, say, state, may }) {
  let timer = null;
  let shown = false;

  const nodes = () => state.resources.filter((resource) => resource.kind === 'Node');
  const names = (kind) => state.resources.filter((resource) => resource.kind === kind).map((resource) => resource.metadata.name).sort();

  /** A select's options, as they are now, with what was chosen kept if it is still there. */
  function fill(select, options) {
    const kept = select.value;
    select.replaceChildren(...options.map(([value, text]) => h('option', { value }, text)));
    if (options.some(([value]) => value === kept)) select.value = kept;
  }

  /** The nodes' addresses, and the nodes that keep a key: from what the board already holds. */
  function draw() {
    const addresses = nodes()
      .filter((node) => reachable(node.status?.address))
      .sort((a, b) => a.metadata.name.localeCompare(b.metadata.name))
      .map((node) => [node.status.address, `${node.status.address}  (${node.metadata.name})`]);
    // (None is chosen for the person: a node's address is its own word, and the token goes to it.)
    fill($('token-at'), [['', 'choose the node the new machine will reach'], ...addresses]);
    const keyed = names('NodeKey');
    fill($('recovery-node'), keyed.length ? keyed.map((name) => [name, name]) : [['', 'no node keeps its state encrypted']]);
    // What the server asks of the caller (a token and netboot: the right to apply Nodes, Roles and
    // RoleBindings; a key: NodeKeys), said up front, with the actions that would be refused off.
    const lets = ['Node', 'Role', 'RoleBinding'].every((kind) => may('apply', kind));
    const keys = may('apply', 'NodeKey');
    const needs = (id, ok, kinds) => {
      const line = $(id);
      if (!ok) say(line, `You may not: it needs the right to apply ${kinds}.`, 'bad');
      else if (line.textContent.startsWith('You may not')) say(line, '');
    };
    needs('token-check', lets, 'Nodes, Roles and RoleBindings');
    needs('netboot-check', lets, 'Nodes, Roles and RoleBindings');
    needs('recovery-check', keys, 'NodeKeys');
    $('token-make').disabled = !lets;
    $('netboot-on').disabled = $('netboot-off').disabled = !lets;
    $('recovery-make').disabled = !keys || keyed.length === 0;
  }

  // ── A secret, shown once ──────────────────────────────────────────────────────────

  async function copy(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast('Copied.');
    } catch {
      toast('The browser would not copy: select it, and copy it by hand.', true);
    }
  }

  const secret = (warning, label, text, big = false, picture = null) => h('div', { class: 'secret' },
    h('p', { class: 'warning', role: 'alert' }, warning),
    picture,
    h('p', { class: 'what', id: 'secret-what' }, label),
    h('pre', { class: big ? 'key' : '', tabindex: 0, 'aria-labelledby': 'secret-what' }, text),
    h('div', { class: 'tools' },
      h('button', { type: 'button', class: 'small', onclick: () => copy(text) }, 'Copy'),
      h('span', { class: 'dim' }, 'A copy stays on the clipboard until something else is copied: clear it when you have used it.')),
  );

  // ── 01: a join token ──────────────────────────────────────────────────────────────

  async function token() {
    const trust = $('token-trust').value;
    const address = $('token-at').value;
    say($('token-check'), '');
    const made = await ask({
      title: 'Make a join token?',
      body: h('p', {}, `A machine with it can join this cluster as ${trust === 'worker' ? 'a worker, which only runs what it is given' : 'a control node, which votes and may do everything'}, for the next hour. Whoever holds it can do that: show it to nobody you would not let in.`),
      yes: 'Make the token',
      danger: trust === 'control',
      act: () => api('POST', `tokens?trust=${trust}`),
    });
    if (!made) return;
    await ask({
      title: 'A join token',
      body: secret(
        'Shown this once, and good for an hour. It is kept nowhere: close this and it is gone.',
        'join: for kith-install.yaml, the answers file of the installer (the website\'s installer page writes the rest)',
        joinBlock(address, made.token),
      ),
    });
  }

  // ── 02: netboot ───────────────────────────────────────────────────────────────────

  function drawNetboot(got) {
    const on = got.on === true;
    $('netboot-said').textContent = on
      ? `on, ${minutesLeft(got.secondsLeft)} left, disk ${got.disk}${got.encrypt ? ', encrypted' : ''}`
      : 'off';
    $('netboot-on').closest('.stop').classList.toggle('on', on);
    $('netboot-off').hidden = !on;
    $('netboot-on').textContent = on ? 'Turn on again' : 'Turn on';
    const line = (mac, state, said) => h('li', {}, h('code', {}, mac), h('span', { class: state }, said));
    const waits = (one) => (one.approved && one.shown
      ? line(one.mac, 'ok', 'joins: its code was said')
      : line(one.mac, 'dim', `joins once the code on its own console is said: kith node netboot --approve ${one.mac}=CODE`));
    $('netboot-machines').replaceChildren(
      ...(got.machines ?? []).map((one) => line(one.mac, one.served ? 'ok' : 'dim', one.served ? 'was sent the installer' : 'waiting for it to start')),
      ...(got.waiting ?? []).map(waits),
    );
  }

  async function refresh() {
    if ($('netboot-on').disabled) return; // (not allowed: draw said so, and the call would only be refused)
    try {
      drawNetboot(await api('GET', 'netboot'));
      say($('netboot-check'), '');
    } catch (error) {
      $('netboot-said').textContent = '';
      say($('netboot-check'), error.message, 'bad');
    }
  }

  async function netbootOn() {
    const [file] = $('netboot-file').files;
    const macs = cards($('netboot-macs').value);
    const minutes = Number($('netboot-minutes').value);
    const disk = $('netboot-disk').value.trim();
    const wrong = (field, why) => {
      for (const id of ['file', 'macs', 'minutes', 'disk']) $(`netboot-${id}`).removeAttribute('aria-invalid');
      if (why) $(`netboot-${field}`).setAttribute('aria-invalid', 'true');
      say($('netboot-check'), why || '', 'bad');
      return Boolean(why);
    };
    if (wrong('file', !file && 'Choose the boot file: kith-netboot.efi.')
      || wrong('macs', !macs && 'Give the network cards\' addresses of the machines to install.')
      || wrong('minutes', !(Number.isInteger(minutes) && minutes >= 1 && minutes <= 60) && 'Minutes are 1 to 60.')
      || wrong('disk', !/^[A-Za-z0-9]+$/.test(disk) && 'The disk is a name such as nvme0n1, or only.')) return;
    const query = new URLSearchParams({ macs, minutes: String(minutes), disk });
    if ($('netboot-encrypt').checked) query.set('encrypt', 'true');
    const count = macs.split(',').length;
    const got = await ask({
      title: 'Turn netboot on?',
      body: h('div', { class: 'plan' },
        h('p', {}, `For ${minutes} minutes this node answers ${count === 1 ? 'the machine' : `${count} machines`} that start from the network with these cards, and installs kith on each. ${disk === 'only' ? 'Each one\'s only disk is' : `Disk ${disk} of each is`} erased, and what it held is gone.`),
        h('pre', {}, macs.split(',').join('\n')),
      ),
      yes: 'Turn on',
      danger: true,
      act: () => api('PUT', `netboot?${query}`, file),
    });
    if (got) {
      drawNetboot(got);
      toast('Netboot is on.');
    }
  }

  async function netbootOff() {
    const got = await ask({
      title: 'Turn netboot off?',
      body: h('p', {}, 'No machine is answered after this, and one that has not yet been sent the installer will not be.'),
      yes: 'Turn off',
      danger: true,
      act: () => api('DELETE', 'netboot'),
    });
    if (got) {
      drawNetboot(got);
      toast('Netboot is off.');
    }
  }

  // ── 03: a recovery key ────────────────────────────────────────────────────────────

  async function recovery() {
    const node = $('recovery-node').value;
    if (!node) return;
    const made = await ask({
      title: `A new recovery key for ${node}?`,
      body: h('p', {}, `The recovery key ${node} has now stops working at once: a disk or a note that holds it opens nothing. The new one is shown once.`),
      yes: 'Make a new key',
      danger: true,
      act: () => api('POST', `lock/${encodeURIComponent(node)}/recovery`),
    });
    if (!made) return;
    await ask({
      title: `The recovery key of ${made.node}`,
      body: secret(
        `Write it down now, somewhere safe. It is shown this once and kept nowhere. The old key no longer works.`,
        `recovery key of ${made.node}`,
        made.recovery,
        true,
      ),
    });
  }

  // ── 04: a peer, a phone, gets in ──────────────────────────────────────────────────

  /**
   * `kith peer add`, from the RemotePeer list: kithd makes the peer's key and answers its
   * WireGuard configuration once. It is shown as a code on a canvas and as text, in a dialog
   * that keeps nothing: the closed dialog is emptied, and the page has no storage of it.
   */
  async function addPeer() {
    const nodesWithPeople = nodes().filter((node) => typeof node.status?.people?.endpoint === 'string');
    const levels = names('AccessLevel');
    const name = h('input', { id: 'peer-name', type: 'text', autocomplete: 'off', spellcheck: 'false', maxlength: '63', placeholder: 'phone' });
    const node = h('select', { id: 'peer-node' }, nodesWithPeople.map((one) => h('option', { value: one.metadata.name }, `${one.metadata.name}  (${one.status.people.endpoint})`)));
    const level = h('select', { id: 'peer-level' }, levels.map((one) => h('option', { value: one }, one)));
    const field = (id, label, control, hint) => h('div', { class: 'field' }, h('label', { for: id }, label), control, h('span', { class: 'hint' }, hint));
    const asked = await ask({
      title: 'Add a peer',
      body: h('div', { class: 'peer' },
        h('p', {}, 'Makes a key for the new peer here, lets it in at the level you choose, and shows its WireGuard configuration once, as a picture for the phone\'s WireGuard app to scan. Its private key is kept nowhere: not by kithd, not by this page.'),
        h('div', { class: 'fields' },
          field('peer-name', 'name', name, 'What the peer is called: a name of a RemotePeer, in lower case.'),
          field('peer-node', 'connects to', node, 'The node it reaches the mesh through: one started with --people and --people-endpoint.'),
          field('peer-level', 'level', level, 'The AccessLevel: what it may reach.')),
        !nodesWithPeople.length && h('p', { class: 'warning' }, 'No node has told of a people device with an endpoint: start one with --people and --people-endpoint.'),
        !levels.length && h('p', { class: 'warning' }, 'There is no AccessLevel yet: apply one, which says what a peer may reach.')),
      yes: 'Make the peer',
      act: () => {
        if (!name.value.trim()) throw new Error('Name the peer.');
        if (!node.value || !level.value) throw new Error('Choose the node it connects to and a level.');
        const body = { name: name.value.trim(), node: node.value, level: level.value };
        // A name that is a RemotePeer already has a key: a new one ends the old, so it is asked for first.
        if (names('RemotePeer').includes(body.name)) return { taken: body };
        return api('POST', 'peers', body);
      },
    });
    if (!asked) return;
    let made = asked;
    if (asked.taken) {
      made = await ask({
        title: `A new key for ${asked.taken.name}?`,
        body: h('p', {}, `${asked.taken.name} is a peer already, with a key. A new key ends the old at once: the phone that holds it stops reaching the mesh until it has the new configuration, shown once.`),
        yes: 'Give it a new key',
        danger: true,
        act: () => api('POST', 'peers', { ...asked.taken, replace: true }),
      });
      if (!made) return;
    }
    let picture;
    try {
      picture = h('canvas', { class: 'qr', role: 'img', 'aria-label': `The WireGuard configuration of ${made.name}, as a QR code: scan it in the WireGuard app` });
      drawCode(picture, qr(made.config));
    } catch (error) {
      picture = h('p', { class: 'dim' }, `No picture: ${error.message}. Copy the text into the app.`);
    }
    await ask({
      title: `${made.name}: its WireGuard configuration`,
      body: secret(
        'Shown this once, and kept nowhere: close this and it is gone. Show it to the phone and to no one else: whoever has this picture is this peer, at the level you gave it.',
        `WireGuard configuration of ${made.name}, for ${made.node}: scan the picture in the WireGuard app, or copy the text`,
        made.config,
        false,
        picture,
      ),
    });
    toast(`${made.name} is a peer of ${made.node}.`);
  }

  // ── The part, in and out of view ──────────────────────────────────────────────────

  const failing = (what) => (error) => say($(what), error.message, 'bad');
  $('peer-add').addEventListener('click', () => addPeer().catch((error) => toast(error.message, true)));
  $('token-make').addEventListener('click', () => token().catch(failing('token-check')));
  $('netboot-on').addEventListener('click', () => netbootOn().catch(failing('netboot-check')));
  $('netboot-off').addEventListener('click', () => netbootOff().catch(failing('netboot-check')));
  $('recovery-make').addEventListener('click', () => recovery().catch(failing('recovery-check')));

  /** Netboot counts down: asked again every few seconds while it is in view. */
  async function poll() {
    window.clearTimeout(timer);
    if (!shown) return;
    if (!document.hidden) await refresh();
    timer = window.setTimeout(poll, 5000);
  }

  return {
    draw,
    show(on) {
      if (on === shown) return;
      shown = on;
      $('install').hidden = !on;
      document.querySelector('.board').hidden = on;
      if (on) $('install-link').setAttribute('aria-current', 'page');
      else $('install-link').removeAttribute('aria-current');
      if (on) draw();
      poll();
    },
  };
}
