// careless-tunnel client dashboard (GPL-3.0-or-later).
//
// Security rules for this file: every string from the API, a mapping, or an
// error is rendered with textContent / DOM creation APIs only. No HTML string
// building, no eval, no inline handlers, no third-party code.
'use strict';

(() => {
  const POLL_MS = 3000;
  const TOAST_MS = 4000;

  const PRESETS = [
    { name: 'Foundry VTT', hint: 'web · port 30000', kind: 'domain', local: 30000, label: 'Foundry VTT' },
    { name: 'Minecraft Java', hint: 'tcp:25565', kind: 'tcp', port: 25565, label: 'Minecraft Java' },
    { name: 'Minecraft Bedrock', hint: 'udp:19132', kind: 'udp', port: 19132, label: 'Minecraft Bedrock' },
    { name: 'Terraria', hint: 'tcp:7777', kind: 'tcp', port: 7777, label: 'Terraria' },
    { name: 'Custom web domain', hint: 'your own website', kind: 'domain' },
    { name: 'Custom TCP/UDP port', hint: 'any game or app', kind: 'tcp' },
  ];

  const KINDS = {
    domain: { badge: 'Web / Domain', tone: 'web', web: true },
    http: { badge: 'Web / HTTP', tone: 'web', web: true },
    tls: { badge: 'Web / HTTPS', tone: 'web', web: true },
    tcp: { badge: 'TCP', tone: 'tcp', web: false },
    udp: { badge: 'UDP', tone: 'udp', web: false },
  };

  const STATES = {
    connected: { badge: 'Connected', tone: 'good' },
    connecting: { badge: 'Connecting…', tone: 'warn' },
    reconnecting: { badge: 'Reconnecting…', tone: 'warn' },
    error: { badge: 'Disconnected', tone: 'bad' },
    paused: { badge: 'Paused', tone: 'muted' },
  };

  // The `http` kind under its two names: on a server that sets up HTTPS by
  // itself it is the normal way to share a website.
  const HTTP_LABEL = 'Website, plain HTTP only (domain name)';
  const AUTO_HTTPS_LABEL = 'Website on your own domain (automatic HTTPS)';

  const COPY_LABEL = 'Copy';
  // Pending "restore the Copy label" timers, one per button.
  const copyTimers = new WeakMap();

  const view = {
    status: null,
    csrf: '',
    timer: null,
    pending: null,
    editing: null, // null, { mode: 'add' }, or { mode: 'edit', id, revision }
    renderedKey: '',
    toastTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  // Creates an element. `text` sets textContent; `on*` adds listeners; other
  // keys become attributes (values are developer-chosen or plain text).
  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key === 'className') node.className = value;
      else if (key === 'text') node.textContent = String(value);
      else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? '' : String(value));
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function show(node, visible) {
    node.hidden = !visible;
  }

  function setText(node, text) {
    node.textContent = text || '';
    show(node, Boolean(text));
  }

  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  }

  async function api(method, path, body) {
    const headers = { Accept: 'application/json' };
    const init = { method, headers, cache: 'no-store', credentials: 'same-origin' };
    if (method !== 'GET') {
      headers['X-CT-CSRF'] = view.csrf;
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
    }
    let response;
    try {
      response = await fetch(path, init);
    } catch (_) {
      // The dashboard closes connections after a fixed lifetime; a status
      // poll that raced such a close is safe to send once more.
      try {
        if (method !== 'GET') throw new Error('not retried');
        response = await fetch(path, init);
      } catch (_) {
        throw new ApiError(0, 'Cannot reach careless-tunnel on this computer. Is it still running?');
      }
    }
    let data = null;
    try {
      data = await response.json();
    } catch (_) {
      data = null;
    }
    if (!response.ok) {
      const message = data && typeof data.error === 'string' ? data.error : `Request failed (HTTP ${response.status}).`;
      throw new ApiError(response.status, message);
    }
    return data;
  }

  // State-changing request. If careless-tunnel restarted, its CSRF token
  // changed: fetch the new one and retry once.
  async function mutate(method, path, body) {
    try {
      return await api(method, path, body);
    } catch (error) {
      if (error.status === 403 && error.message.includes('X-CT-CSRF')) {
        await refresh();
        return api(method, path, body);
      }
      throw error;
    }
  }

  function refresh() {
    if (!view.pending) {
      view.pending = api('GET', '/api/status')
        .then(applyStatus)
        .catch((error) => renderOffline(error.message))
        .finally(() => {
          view.pending = null;
        });
    }
    return view.pending;
  }

  function schedule() {
    clearTimeout(view.timer);
    view.timer = null;
    if (document.hidden || view.editing) return;
    view.timer = setTimeout(async () => {
      await refresh();
      schedule();
    }, POLL_MS);
  }

  // ---------------------------------------------------------------- status

  function applyStatus(status) {
    view.status = status;
    view.csrf = typeof status.csrf_token === 'string' ? status.csrf_token : '';
    renderHeader(status);
    renderServices(status);
    $('footer-version').textContent = `careless-tunnel ${status.version || ''}`.trim();
    updatePreview();
  }

  function setBadge(text, tone) {
    const badge = $('status-badge');
    badge.textContent = text;
    badge.className = `badge tone-${tone}`;
  }

  function plural(count, word) {
    return `${count} ${word}${count === 1 ? '' : 's'}`;
  }

  function formatSince(seconds) {
    if (!seconds) return '';
    const date = new Date(seconds * 1000);
    const minutes = Math.max(0, Math.floor((Date.now() - date.getTime()) / 60000));
    let ago = 'just now';
    if (minutes >= 1440) ago = `for ${plural(Math.floor(minutes / 1440), 'day')}`;
    else if (minutes >= 60) ago = `for ${plural(Math.floor(minutes / 60), 'hour')}`;
    else if (minutes >= 1) ago = `for ${plural(minutes, 'minute')}`;
    return `Online since ${date.toLocaleString()} (${ago}).`;
  }

  function renderHeader(status) {
    const info = STATES[status.state] || STATES.error;
    setBadge(info.badge, info.tone);
    const server = status.server || 'the tunnel server';
    const count = Array.isArray(status.mappings) ? status.mappings.length : 0;
    let title;
    let detail;
    switch (status.state) {
      case 'connected':
        title = `Connected to ${server}`;
        detail = [formatSince(status.connected_since), `Sharing ${plural(count, 'service')}.`].filter(Boolean).join(' ');
        break;
      case 'connecting':
        title = `Connecting to ${server}…`;
        detail = 'Setting up your services with the tunnel server. This usually takes a second.';
        break;
      case 'reconnecting':
        title = `Reconnecting to ${server}…`;
        detail = 'Applying your changes with the tunnel server. This usually takes a second.';
        break;
      case 'paused':
        title = 'Nothing is shared right now';
        detail = 'Add a service below and it goes online right away.';
        break;
      default:
        if (Array.isArray(status.mappings) && status.mappings.some((mapping) => mapping.problem)) {
          title = `${server} refused one of your services`;
          detail = 'Change or remove the service marked in red below. Everything else comes back online right away.';
          break;
        }
        title = `Can't connect to ${server}`;
        detail = 'careless-tunnel keeps retrying automatically. Your services come back as soon as the server is reachable.';
    }
    $('status-title').textContent = title;
    $('status-detail').textContent = detail;
    setText($('status-error'), status.last_error || '');
    show($('reconnect-button'), status.state !== 'paused');
    $('persist-note').textContent = status.persisted
      ? `Changes are saved to ${status.config_path} and kept after a restart.`
      : 'Changes apply right away but are forgotten when careless-tunnel restarts. Start it with --config <file> to keep them.';
  }

  function renderOffline(message) {
    setBadge('Dashboard offline', 'bad');
    $('status-title').textContent = 'careless-tunnel is not responding';
    $('status-detail').textContent = 'Start careless-tunnel again on this computer; this page reconnects by itself.';
    setText($('status-error'), message);
    show($('reconnect-button'), false);
  }

  function isLocalTarget(ip) {
    return ip === '127.0.0.1' || ip === '::1';
  }

  function healthPill(mapping) {
    const port = mapping.local_port;
    if (mapping.kind === 'udp') {
      return el('span', { className: 'pill tone-info', text: `UDP port ${port}`, title: 'UDP services cannot be checked automatically.' });
    }
    if (mapping.local_reachable) {
      return el('span', { className: 'pill tone-good', text: `App running on port ${port}` });
    }
    return el('span', { className: 'pill tone-muted', text: `Waiting for app on port ${port}`, title: 'Start the game or app on this computer.' });
  }

  function isSafeWebAddress(address) {
    return /^https?:\/\/[a-z0-9.-]+$/.test(address);
  }

  // The automatic HTTPS progress of a service while there is something to
  // tell: the server is still setting up its secure address, or needs help.
  function unfinishedSetup(mapping) {
    const setup = mapping.setup;
    if (!setup || typeof setup !== 'object' || setup.state === 'ready') return null;
    return { waiting: setup.state === 'pending', text: String(setup.text || '') };
  }

  function serviceCard(mapping, index) {
    const kind = KINDS[mapping.kind] || KINDS.tcp;
    const address = String(mapping.public_address || '');
    // To friends, an `http` service the server adds HTTPS to is a secure website.
    const badge = mapping.kind === 'http' && address.startsWith('https://') ? KINDS.tls.badge : kind.badge;
    const setup = unfinishedSetup(mapping);
    let addressRow;
    if (setup) {
      // Not reachable yet: say where it will be, without offering to copy or open it.
      addressRow = el('div', { className: 'address not-ready' }, el('code', { text: address }));
    } else {
      const copyButton = el('button', {
        type: 'button',
        className: 'btn small',
        text: COPY_LABEL,
        'aria-label': `Copy address for ${mapping.label}`,
        onclick: (event) => copyText(address, event.currentTarget),
      });
      addressRow = el('div', { className: 'address' }, el('code', { text: address }), copyButton);
      if (isSafeWebAddress(address)) {
        addressRow.append(el('a', { className: 'btn small ghost', href: address, target: '_blank', rel: 'noopener noreferrer', text: 'Open' }));
      }
    }
    let cardClass = 'card service';
    if (mapping.problem) cardClass += ' has-problem';
    else if (setup && !setup.waiting) cardClass += ' has-warning';
    const target = isLocalTarget(mapping.target_ip) ? 'Your PC' : mapping.target_ip;
    return el(
      'article',
      { className: cardClass },
      el(
        'div',
        { className: 'service-head' },
        el('span', { className: `kind tone-${kind.tone}`, text: badge }),
        el('h3', { text: mapping.label }),
      ),
      el('p', { className: 'spec', text: mapping.spec }),
      mapping.problem ? el('p', { className: 'service-problem', role: 'alert', text: mapping.problem }) : null,
      setup
        ? el('p', { className: setup.waiting ? 'service-setup is-pending' : 'service-setup is-problem', role: setup.waiting ? 'status' : 'alert', text: setup.text })
        : null,
      el('div', { className: 'row' }, el('span', { className: 'row-label', text: setup ? 'Friends will connect to' : 'Friends connect to' }), addressRow),
      mapping.kind === 'domain' ? el('p', { className: 'hint', text: 'Works with both http:// and https:// (your app handles HTTPS itself).' }) : null,
      el(
        'div',
        { className: 'row' },
        el('span', { className: 'row-label', text: 'On this computer' }),
        el('div', { className: 'local' }, el('span', { text: `${target} → port ${mapping.local_port}` }), healthPill(mapping)),
      ),
      mapping.from_command_line ? el('p', { className: 'hint', text: 'Part of the startup command.' }) : null,
      el(
        'div',
        { className: 'actions' },
        el('button', { type: 'button', className: 'btn small ghost', text: 'Edit', 'aria-label': `Edit ${mapping.label}`, onclick: () => openEditor({ mode: 'edit', mapping, index }) }),
        el('button', { type: 'button', className: 'btn small danger', text: 'Remove', 'aria-label': `Remove ${mapping.label}`, onclick: () => removeMapping(mapping) }),
      ),
    );
  }

  function renderServices(status) {
    const mappings = Array.isArray(status.mappings) ? status.mappings : [];
    const key = JSON.stringify(mappings);
    show($('empty'), mappings.length === 0);
    if (key === view.renderedKey) return;
    view.renderedKey = key;
    $('services').replaceChildren(...mappings.map(serviceCard));
  }

  // --------------------------------------------------------------- actions

  function toast(message, isError) {
    const node = $('toast');
    node.textContent = message;
    node.className = `toast ${isError ? 'tone-bad' : 'tone-good'}`;
    show(node, true);
    clearTimeout(view.toastTimer);
    view.toastTimer = setTimeout(() => show(node, false), TOAST_MS);
  }

  async function copyText(text, button) {
    let copied = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        copied = true;
      }
    } catch (_) {
      copied = false;
    }
    if (!copied) {
      const helper = el('textarea', { className: 'clipboard-helper', readonly: true, 'aria-hidden': 'true' });
      helper.value = text;
      document.body.append(helper);
      helper.select();
      try {
        copied = document.execCommand('copy');
      } catch (_) {
        copied = false;
      }
      helper.remove();
    }
    // Always restore the fixed label: reading the current text would capture
    // "Copied!" on a quick second click and leave the button stuck on it.
    button.textContent = copied ? 'Copied!' : 'Copy failed';
    clearTimeout(copyTimers.get(button));
    copyTimers.set(button, setTimeout(() => {
      copyTimers.delete(button);
      button.textContent = COPY_LABEL;
    }, 1500));
  }

  async function removeMapping(mapping) {
    let question = `Remove "${mapping.label}" (${mapping.spec})?\n\nFriends will no longer be able to connect to it.`;
    if (mapping.from_command_line) {
      question += '\n\nIt is part of the startup command, so it comes back the next time careless-tunnel starts.';
    }
    if (!window.confirm(question)) return;
    try {
      applyStatus(await mutate('DELETE', `/api/mappings/${encodeURIComponent(mapping.id)}`));
      toast(`Removed ${mapping.label}.`);
    } catch (error) {
      toast(error.message, true);
    }
  }

  async function reconnectNow() {
    const button = $('reconnect-button');
    button.disabled = true;
    try {
      applyStatus(await mutate('POST', '/api/reconnect'));
      toast('Reconnecting…');
    } catch (error) {
      toast(error.message, true);
    } finally {
      button.disabled = false;
    }
  }

  // ---------------------------------------------------------------- editor

  const fields = {
    kind: () => $('f-kind'),
    domain: () => $('f-domain'),
    port: () => $('f-port'),
    local: () => $('f-local'),
    label: () => $('f-label'),
  };

  function isWebKind(kind) {
    return Boolean(KINDS[kind] && KINDS[kind].web);
  }

  // What the server said about itself. Until it has, nothing is ruled out.
  // `autoHttps` lists the domains under which the server sets up HTTPS by
  // itself for an `http` service; empty when it does not (or is too old to say).
  function serverInfo() {
    const info = view.status && view.status.server_info;
    if (!info || !info.known) return { known: false, http: true, tls: true, domains: [], proxies: [], autoHttps: [] };
    const approved = info.http && info.auto_https && Array.isArray(info.auto_https.domains) ? info.auto_https.domains.map(String) : [];
    return {
      known: true,
      http: Boolean(info.http),
      tls: Boolean(info.tls),
      domains: Array.isArray(info.domains) ? info.domains.map(String) : [],
      proxies: Array.isArray(info.proxies) ? info.proxies : [],
      autoHttps: approved,
    };
  }

  // Whether `host` is an approved domain or a name below one.
  function autoHttpsCovers(info, host) {
    return info.autoHttps.some((domain) => host === domain || host.endsWith(`.${domain}`));
  }

  // The kind a new website starts as, or '' when the server takes none. With
  // automatic HTTPS that is `http`: the server adds the secure address itself.
  function defaultWebKind(info) {
    if (info.autoHttps.length) return 'http';
    return kindOffered('domain', info) ? 'domain' : '';
  }

  // The DNS steps for a name the server sets up HTTPS for, as list items.
  function autoHttpsSteps(info) {
    const ip = view.status && typeof view.status.server_ip === 'string' ? view.status.server_ip : '';
    const record = ip.includes(':') ? 'AAAA' : 'A';
    const target = ip ? `pointing to ${ip}` : 'pointing to this server\u2019s IP address (ask the server admin for it)';
    return [
      `Where you manage your domain, create a DNS record for the name (for example game.${info.autoHttps[0]}): type ${record}, ${target}. Switch off any proxy (\u201cDNS only\u201d in Cloudflare).`,
      'Type that name here, fill in the port your app uses on this computer, and add the service.',
      'The secure address is set up automatically, usually within a minute. The service\u2019s card shows the progress.',
    ].map((text) => el('li', { text }));
  }

  // `domain` needs both listeners on the server; `http` and `tls` need one.
  function kindOffered(kind, info) {
    if (!isWebKind(kind)) return true;
    if (kind === 'http') return info.http;
    if (kind === 'tls') return info.tls;
    return info.http && info.tls;
  }

  function proxyHost(info, port) {
    const proxy = info.proxies.find((entry) => Number(entry.port) === port);
    return proxy ? String(proxy.host) : '';
  }

  // Greys out what the server does not offer and explains why.
  function describeServer() {
    const info = serverInfo();
    const automatic = info.autoHttps.length > 0;
    const select = fields.kind();
    for (const option of select.options) {
      option.disabled = !kindOffered(option.value, info);
      if (option.value !== 'http') continue;
      const name = automatic ? AUTO_HTTPS_LABEL : HTTP_LABEL;
      if (option.textContent !== name) option.textContent = name;
    }
    let kindHint = '';
    if (!info.http && !info.tls) {
      kindHint = 'This server does not share websites by domain name. Share the app\u2019s port with \u201cGame or app (TCP port)\u201d instead.';
    } else if (!info.http) {
      kindHint = 'This server only routes HTTPS domains, so only \u201cHTTPS passthrough\u201d websites can be shared by domain name.';
    } else if (!info.tls) {
      kindHint = automatic
        ? 'This server takes care of HTTPS itself, so the other website options are switched off.'
        : 'This server only routes plain HTTP domains, so only \u201cplain HTTP\u201d websites can be shared by domain name.';
    }
    setText($('hint-kind'), kindHint);
    const list = $('domain-list');
    list.replaceChildren(...info.domains.map((host) => el('option', { value: host })));
    // A website the server sets up HTTPS for needs no admin, only a DNS record.
    const guided = automatic && select.value === 'http';
    const steps = $('steps-domain');
    steps.replaceChildren(...(guided ? autoHttpsSteps(info) : []));
    show(steps, guided);
    fields.domain().placeholder = guided ? `game.${info.autoHttps[0]}` : 'play.example.com';
    if (guided) {
      $('hint-domain').textContent = `Use a name under one of the domains this server has approved: ${info.autoHttps.join(', ')}. It gets a secure https:// address automatically. How to add one:`;
    } else {
      $('hint-domain').textContent = info.domains.length
        ? `This server serves: ${info.domains.join(', ')}. A new name has to be set up by the server admin first. To share a second app, a TCP port needs no new name.`
        : 'Only a name the server admin has already set up will work; a new one cannot be made up here. To share a second app, a TCP port needs no new name.';
    }
    const host = (view.status && view.status.public_host) || 'the server';
    $('hint-port').textContent = `Friends connect to ${host}:<port>. Each app needs its own port, and the app on this computer must use the same port number.`;
    return info;
  }

  function cleanHost(raw) {
    return raw
      .trim()
      .toLowerCase()
      .replace(/^[a-z]+:\/\//, '')
      .replace(/\/.*$/, '')
      .replace(/\.$/, '');
  }

  function hostError(host) {
    if (!host) return 'Enter the domain name, for example play.example.com.';
    if (host.length > 253) return 'That domain name is too long.';
    if (!/^[a-z0-9.-]+$/.test(host)) return 'Use only letters, numbers, dots, and dashes.';
    const labels = host.split('.');
    if (labels.length < 2) return 'A domain name needs at least one dot, like play.example.com.';
    if (/^[0-9]+$/.test(labels[labels.length - 1])) return 'Use a domain name, not an IP address.';
    const badLabel = labels.some((label) => label.length < 1 || label.length > 63 || label.startsWith('-') || label.endsWith('-'));
    return badLabel ? 'That domain name is not valid.' : '';
  }

  function parsePort(raw) {
    const value = raw.trim();
    if (!/^[0-9]{1,5}$/.test(value)) return null;
    const port = Number(value);
    return port >= 1 && port <= 65535 ? port : null;
  }

  // Builds the tunnel setting from the form. Returns { spec, address, errors }.
  function readForm() {
    const kind = fields.kind().value;
    const errors = {};
    let spec = '';
    let address = '';
    const label = fields.label().value.trim();
    const info = serverInfo();
    let warning = '';
    if (label.length > 64) errors.label = 'Keep the name under 64 characters.';
    if (isWebKind(kind)) {
      const host = cleanHost(fields.domain().value);
      const local = parsePort(fields.local().value);
      // With automatic HTTPS the approved domains decide what an `http` name
      // may be; names the admin set up by hand keep working too.
      const automatic = kind === 'http' && info.autoHttps.length > 0;
      const secured = automatic && autoHttpsCovers(info, host);
      let problem = hostError(host);
      if (!problem && automatic) {
        if (!secured && !info.domains.includes(host)) {
          problem = `This server only sets up names under: ${info.autoHttps.join(', ')}. For a name under another domain, the server admin has to approve that domain first.`;
        }
      } else if (!problem && info.domains.length && !info.domains.includes(host)) {
        problem = `This server does not serve ${host}. Pick one of: ${info.domains.join(', ')}.`;
      }
      if (!kindOffered(kind, info)) errors.form = 'This server does not offer this kind of website sharing. Pick another option under \u201cWhat are you sharing?\u201d.';
      if (problem) errors.domain = problem;
      if (local === null) errors.local = 'Enter a port between 1 and 65535.';
      if (!problem && local !== null) {
        spec = `${kind}:${host}:${local}`;
        address = `${kind === 'http' && !secured ? 'http' : 'https'}://${host}`;
      }
    } else {
      const port = parsePort(fields.port().value);
      if (port === null) errors.port = 'Enter a port between 1 and 65535.';
      else {
        spec = `${kind}:${port}`;
        const host = (view.status && view.status.public_host) || 'your-server';
        const proxied = kind === 'tcp' ? proxyHost(info, port) : '';
        address = proxied ? `https://${proxied}` : `${host}:${port}`;
        if (port < 1024) warning = `Most servers refuse ports below 1024. If the tunnel goes offline after adding this, change the app to a port of 1024 or higher (for example 8443).`;
      }
    }
    if (spec && view.status && Array.isArray(view.status.mappings)) {
      const editingId = view.editing && view.editing.mode === 'edit' ? view.editing.id : null;
      const duplicate = view.status.mappings.some((mapping) => mapping.id === spec && mapping.id !== editingId);
      if (duplicate) errors.form = 'This is already shared.';
    }
    return { kind, spec, address, label, errors, warning };
  }

  function updatePreview(showErrors) {
    if (!view.editing) return;
    const kind = fields.kind().value;
    show($('row-domain'), isWebKind(kind));
    show($('row-local'), isWebKind(kind));
    show($('row-port'), !isWebKind(kind));
    describeServer();
    const form = readForm();
    setText($('warn-port'), form.warning);
    $('preview-address').textContent = form.address || '…';
    $('preview-spec').textContent = form.spec || '…';
    for (const name of ['domain', 'port', 'local', 'label']) {
      const input = fields[name]();
      const touched = showErrors || input.dataset.touched === 'yes';
      const message = touched ? form.errors[name] || '' : '';
      setText($(`err-${name}`), message);
      input.setAttribute('aria-invalid', message ? 'true' : 'false');
    }
    setText($('form-error'), form.errors.form || '');
    return form;
  }

  function resetField(input, value) {
    input.value = value === undefined || value === null ? '' : String(value);
    input.dataset.touched = 'no';
    input.dataset.preset = 'no';
  }

  function openEditor(options) {
    const editor = $('editor');
    const mapping = options.mapping;
    view.editing = options.mode === 'edit'
      ? { mode: 'edit', id: mapping.id, revision: view.status ? view.status.revision : undefined }
      : { mode: 'add' };
    clearTimeout(view.timer);
    $('editor-title').textContent = mapping ? `Edit ${mapping.label}` : 'Add a service';
    $('save-button').textContent = mapping ? 'Save changes' : 'Add service';
    show($('presets'), !mapping);
    show($('presets').previousElementSibling, !mapping);
    fields.kind().value = mapping ? mapping.kind : defaultWebKind(serverInfo()) || 'tcp';
    resetField(fields.domain(), mapping ? mapping.domain : '');
    resetField(fields.local(), mapping && isWebKind(mapping.kind) ? mapping.local_port : '');
    resetField(fields.port(), mapping && !isWebKind(mapping.kind) ? mapping.public_port : '');
    resetField(fields.label(), mapping && mapping.custom_label ? mapping.label : '');
    setText($('form-error'), '');
    show(editor, true);
    updatePreview(false);
    editor.scrollIntoView({ behavior: 'smooth', block: 'start' });
    (mapping ? fields.label() : fields.kind()).focus({ preventScroll: true });
  }

  function closeEditor() {
    view.editing = null;
    show($('editor'), false);
    refresh().then(schedule);
  }

  function applyPreset(preset) {
    // A web preset becomes the kind of website this server takes. On a server
    // without domain routing it shares the app's port instead.
    const kind = isWebKind(preset.kind) ? defaultWebKind(serverInfo()) || 'tcp' : preset.kind;
    const offered = isWebKind(kind) === isWebKind(preset.kind);
    fields.kind().value = kind;
    resetField(fields.domain(), '');
    resetField(fields.local(), offered ? preset.local : '');
    resetField(fields.port(), offered ? preset.port : preset.local);
    resetField(fields.label(), preset.label);
    // A preset's name is only a suggestion: it is cleared if the type changes.
    fields.label().dataset.preset = preset.label ? 'yes' : 'no';
    updatePreview(false);
    const first = isWebKind(kind) ? fields.domain() : fields.port();
    if (!first.value) first.focus();
    else $('save-button').focus();
  }

  async function submitEditor(event) {
    event.preventDefault();
    const form = updatePreview(true);
    if (!form || !form.spec || Object.keys(form.errors).length > 0) return;
    const button = $('save-button');
    button.disabled = true;
    try {
      let status;
      if (view.editing.mode === 'edit') {
        // Edit just this mapping. The server refuses (409) if anything
        // changed since the editor opened, instead of this tab overwriting
        // another tab's changes with its stale copy of the list.
        status = await mutate('PUT', `/api/mappings/${encodeURIComponent(view.editing.id)}`, {
          revision: view.editing.revision,
          spec: form.spec,
          label: form.label || null,
        });
      } else {
        status = await mutate('POST', '/api/mappings', { spec: form.spec, label: form.label || null });
      }
      view.editing = null;
      show($('editor'), false);
      applyStatus(status);
      toast('Saved. Updating the tunnel…');
      schedule();
    } catch (error) {
      setText($('form-error'), error.message);
      if (error.status === 409) {
        // Show the current list and let the next save apply to it.
        await refresh();
        if (view.editing && view.status) view.editing.revision = view.status.revision;
      }
    } finally {
      button.disabled = false;
    }
  }

  function setupEditor() {
    const presets = $('presets');
    for (const preset of PRESETS) {
      presets.append(
        el(
          'button',
          { type: 'button', className: 'chip', onclick: () => applyPreset(preset) },
          el('span', { className: 'chip-name', text: preset.name }),
          el('span', { className: 'chip-hint', text: preset.hint }),
        ),
      );
    }
    for (const name of ['domain', 'port', 'local', 'label']) {
      const input = fields[name]();
      input.addEventListener('input', () => updatePreview(false));
      input.addEventListener('blur', () => {
        if (input.value.trim()) input.dataset.touched = 'yes';
        updatePreview(false);
      });
    }
    fields.label().addEventListener('input', () => {
      fields.label().dataset.preset = 'no';
    });
    fields.kind().addEventListener('change', () => {
      if (fields.label().dataset.preset === 'yes') resetField(fields.label(), '');
      updatePreview(false);
    });
    $('editor-form').addEventListener('submit', submitEditor);
    $('cancel-button').addEventListener('click', closeEditor);
    $('add-button').addEventListener('click', () => openEditor({ mode: 'add' }));
    $('reconnect-button').addEventListener('click', reconnectNow);
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && view.editing) closeEditor();
    });
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      clearTimeout(view.timer);
      view.timer = null;
    } else {
      refresh().then(schedule);
    }
  });

  document.addEventListener('DOMContentLoaded', () => {
    setupEditor();
    refresh().then(schedule);
  });
})();
