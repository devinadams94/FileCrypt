// The FileCrypt page. Everything secret that leaves or enters this page goes through
// the sealed channel (channel.js); nothing is written to browser storage.

import { Channel, toBase64 } from './channel.js';

const $ = (id) => document.getElementById(id);
const MAX_KEY_FILE = 8 * 1024 * 1024;

// --- talking to the server --------------------------------------------------------------

class ApiError extends Error {
  constructor(message, code = 'error', status = 0) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

function failure(status, data) {
  const error = data && data.error;
  return new ApiError(
    (error && error.message) || `The server answered ${status}.`,
    (error && error.code) || 'error',
    status,
  );
}

async function request(path, body) {
  let response;
  try {
    response = await fetch(path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError('The server could not be reached.', 'network');
  }
  if (!response.ok) throw failure(response.status, await response.json().catch(() => null));
  return response;
}

const post = async (path, body) => (await request(path, body)).json();

// Uploads use XMLHttpRequest because fetch cannot report upload progress.
function upload(path, form, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', path);
    xhr.responseType = 'json';
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) onProgress(event.loaded / event.total);
    };
    xhr.upload.onload = () => onProgress(1);
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300 && xhr.response) resolve(xhr.response);
      else reject(failure(xhr.status, xhr.response));
    };
    xhr.onerror = () => reject(new ApiError('The connection to the server was lost.', 'network'));
    xhr.send(form);
  });
}

// One sealed channel per page, opened when the page loads and renewed if the server
// forgets it (a restart, or an hour of inactivity).
let opening = null;

function channel() {
  if (!opening) {
    opening = Channel.open(post).catch((error) => {
      opening = null;
      throw error;
    });
  }
  return opening;
}

async function withChannel(run) {
  try {
    return await run(await channel());
  } catch (error) {
    if (error.code !== 'session_expired') throw error;
    opening = null;
    return run(await channel());
  }
}

// --- small helpers ----------------------------------------------------------------------

function formatBytes(bytes) {
  const units = ['bytes', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes, unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return unit === 0 ? `${value} bytes` : `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
}

function shortId(fingerprint) {
  return fingerprint.slice(0, 16).toUpperCase().match(/.{4}/g).join(' ');
}

function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

function fileSafe(name) {
  return name.replace(/[^\p{L}\p{N} ._-]+/gu, '').trim().slice(0, 60) || 'key';
}

function showError(message) {
  $('error').textContent = message;
  $('error').hidden = false;
  $('error').scrollIntoView({ block: 'nearest' });
}

function hideError() {
  $('error').hidden = true;
}

function confirmDialog(title, text, action) {
  const dialog = $('confirm');
  $('confirm-title').textContent = title;
  $('confirm-text').textContent = text;
  $('confirm-ok').textContent = action;
  return new Promise((resolve) => {
    const finish = (answer) => {
      $('confirm-ok').onclick = $('confirm-cancel').onclick = dialog.oncancel = null;
      dialog.close();
      resolve(answer);
    };
    $('confirm-ok').onclick = () => finish(true);
    $('confirm-cancel').onclick = () => finish(false);
    dialog.oncancel = () => finish(false);
    dialog.showModal();
    $('confirm-cancel').focus();
  });
}

// --- state ------------------------------------------------------------------------------

const state = {
  info: null,
  mode: 'encrypt',
  lock: 'password',
  busy: false,
  items: { encrypt: [], decrypt: [] },
  recipient: null, // { text, key }: the public key to encrypt to
  unlockKey: null, // { text, key }: the private key file to decrypt with
  newKey: null, // { key, publicText, privateText, saved }
};
let nextItem = 1;

// --- password fields --------------------------------------------------------------------

// Wires up one password input with its show/generate buttons, strength meter and
// "repeat" field. `prefix` is the input's id; the others derive from it.
function passwordField(prefix) {
  const input = $(prefix);
  const show = $(`${prefix}-show`);
  const generate = $(`${prefix}-generate`);
  const meter = $(`${prefix}-meter`);
  const strength = $(`${prefix}-strength`);
  const confirm = $(`${prefix}-confirm`);
  const confirmField = $(`${prefix}-confirm-field`);
  const note = $(`${prefix}-generated`);
  const copy = $(`${prefix}-copy`);
  let score = null, generated = false, ticket = 0, timer = null;

  const reveal = (on) => {
    input.type = on ? 'text' : 'password';
    if (confirm) confirm.type = input.type;
    show.textContent = on ? 'Hide' : 'Show';
    show.setAttribute('aria-pressed', String(on));
  };

  const paint = (result) => {
    if (!meter) return;
    score = result ? result.score : null;
    meter.dataset.score = result && result.score >= 0 ? String(result.score) : '';
    strength.textContent = !result || result.score < 0
      ? ''
      : result.advice ? `${result.label}. ${result.advice.replace(/\.$/, '')}.` : `${result.label}.`;
  };

  // The estimate is made by the server (zxcvbn), so the password goes there sealed.
  const assess = async () => {
    if (!meter) return;
    const mine = ++ticket;
    const value = input.value;
    if (!value) {
      paint(null);
      return;
    }
    try {
      const result = await withChannel(async (sealed) => post('/api/passwords/strength', {
        session: sealed.id,
        password: await sealed.seal('password', value),
      }));
      if (mine === ticket) paint(result);
    } catch {
      if (mine === ticket) paint(null);
    }
  };

  show.addEventListener('click', () => reveal(input.type === 'password'));
  input.addEventListener('input', () => {
    if (generated) {
      generated = false;
      confirmField.hidden = false;
      note.hidden = true;
    }
    clearTimeout(timer);
    timer = setTimeout(assess, 250);
    refresh();
  });
  if (confirm) confirm.addEventListener('input', refresh);
  if (generate) {
    generate.addEventListener('click', async () => {
      hideError();
      try {
        input.value = await withChannel(async (sealed) => {
          const reply = await post('/api/passphrases', { session: sealed.id });
          return sealed.open('passphrase', reply.passphrase);
        });
      } catch (error) {
        showError(error.message);
        return;
      }
      generated = true;
      confirm.value = '';
      confirmField.hidden = true;
      note.hidden = false;
      reveal(true);
      assess();
      refresh();
    });
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(input.value);
        copy.textContent = 'Copied';
      } catch {
        copy.textContent = 'Select it and copy by hand';
      }
      setTimeout(() => { copy.textContent = 'Copy'; }, 2500);
    });
  }

  return {
    get value() { return input.value; },
    get weak() { return score !== null && score <= 1; },
    problem() {
      if (!input.value) return 'Enter a password.';
      if (confirm && !generated && confirm.value !== input.value) return 'The two passwords do not match.';
      return null;
    },
    // Make sure the strength shown is for what is in the field right now.
    async settle() {
      clearTimeout(timer);
      await assess();
    },
    onEnter(action) {
      for (const field of [input, confirm]) {
        if (field) field.addEventListener('keydown', (event) => { if (event.key === 'Enter') action(); });
      }
    },
  };
}

// --- key files --------------------------------------------------------------------------

// Read a .fcpub/.fckey for display. The server verifies it properly when it is used.
async function readKeyFile(file) {
  if (file.size > MAX_KEY_FILE) throw new Error('That is not a FileCrypt key file.');
  let document_;
  try {
    document_ = JSON.parse(await file.text());
  } catch {
    throw new Error('That is not a FileCrypt key file.');
  }
  const role = document_ && document_.filecrypt;
  if ((role !== 'public-key' && role !== 'private-key') || typeof document_.fingerprint !== 'string'
      || !/^[0-9a-f]{64}$/.test(document_.fingerprint) || !Array.isArray(document_.keys)) {
    throw new Error('That is not a FileCrypt key file.');
  }
  return document_;
}

// The public half of a key document. Used when someone picks their own .fckey as the
// key to encrypt to: the private half has no business being uploaded for that.
function publicPart(document_) {
  const { protection, secret, ...rest } = document_;
  return JSON.stringify({ ...rest, filecrypt: 'public-key' });
}

function describeKey(document_) {
  const kind = state.info.key_kinds.find((item) => item.id === document_.kind);
  return {
    name: String(document_.name || 'Unnamed key'),
    kind: kind ? `${kind.label} · ${kind.algorithms}` : String(document_.kind || ''),
    id: shortId(document_.fingerprint),
  };
}

function showKey(prefix, details) {
  $(`${prefix}-info`).hidden = !details;
  $(`${prefix}-none`).hidden = Boolean(details);
  if (details) {
    $(`${prefix}-name`).textContent = details.name;
    $(`${prefix}-kind`).textContent = details.kind;
    $(`${prefix}-id`).textContent = details.id;
  }
}

function setRecipient(recipient) {
  state.recipient = recipient;
  showKey('public-key', recipient && recipient.details);
  refresh();
}

function setUnlockKey(key) {
  state.unlockKey = key;
  showKey('unlock-key', key && key.details);
  $('unlock-key-remove').hidden = !key;
  refresh();
}

function adoptNewKey(made) {
  const document_ = JSON.parse(made.publicText);
  const details = describeKey(document_);
  state.newKey = { ...made, details, saved: false };
  $('keys-name').textContent = details.name;
  $('keys-kind').textContent = details.kind;
  $('keys-id').textContent = `Fingerprint ${details.id}`;
  $('keys-saved').hidden = true;
  $('keys-card').hidden = false;
  // From here on, "encrypt" means "to this key": more files can be added to it.
  setRecipient({ text: made.publicText, details });
  setLock('public-key');
  $('key-name').value = '';
  $('keys-card').scrollIntoView({ block: 'nearest' });
}

// --- the file list ----------------------------------------------------------------------

function addFiles(files) {
  hideError();
  for (const file of files) {
    const item = { id: nextItem++, file, state: 'ready', detail: '', note: '', result: null, saved: false };
    state.items[state.mode].push(item);
    renderItem(item);
    if (state.mode === 'decrypt') recognise(item);
  }
  refresh();
}

// Ask the server what a file to decrypt is. Only its first 64 bytes are sent.
async function recognise(item) {
  try {
    const head = new Uint8Array(await item.file.slice(0, 64).arrayBuffer());
    const found = await post('/api/detect', { head: toBase64(head) });
    if (!found.encrypted) item.note = 'Not a format FileCrypt recognises';
    else if (found.recipient) item.note = `${found.label} ${found.recipient.short_id} (needs that key's .fckey file)`;
    else item.note = found.label;
  } catch {
    item.note = '';
  }
  updateItem(item);
}

function renderItem(item) {
  const row = document.createElement('li');
  const name = document.createElement('span');
  name.className = 'name';
  name.textContent = item.file.name;
  const detail = document.createElement('span');
  detail.className = 'detail';
  const buttons = document.createElement('span');
  buttons.className = 'buttons';
  const save = document.createElement('button');
  save.type = 'button';
  save.className = 'primary';
  save.textContent = 'Save';
  save.addEventListener('click', () => saveItem(item));
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'link';
  remove.textContent = 'Remove';
  remove.addEventListener('click', () => removeItem(item));
  buttons.append(save, remove);
  const bar = document.createElement('span');
  bar.className = 'bar';
  bar.append(document.createElement('b'));
  row.append(name, detail, buttons, bar);
  item.view = { row, detail, save, remove, bar };
  item.list = state.mode;
  $('file-list').append(row);
  updateItem(item);
}

function updateItem(item, progress = null) {
  const { detail, save, remove, bar } = item.view;
  const size = formatBytes(item.file.size);
  detail.className = `detail ${item.state === 'failed' ? 'failed' : item.state === 'done' ? 'done' : ''}`;
  if (item.state === 'ready') detail.textContent = item.note ? `${size} · ${item.note}` : size;
  else if (item.state === 'done') {
    detail.textContent = `${item.result.name} · ${formatBytes(item.result.blob.size)}`
      + (item.saved ? ' · saved' : ' · ready to save');
  } else detail.textContent = item.detail;
  save.hidden = item.state !== 'done';
  remove.hidden = item.state === 'working';
  bar.hidden = item.state !== 'working';
  bar.classList.toggle('busy', progress === 'busy');
  bar.firstChild.style.width = typeof progress === 'number' ? `${Math.round(progress * 100)}%` : '';
}

function saveItem(item) {
  saveBlob(item.result.blob, item.result.name);
  item.saved = true;
  updateItem(item);
  refresh();
}

function removeItem(item) {
  const list = state.items[item.list];
  list.splice(list.indexOf(item), 1);
  item.view.row.remove();
  item.result = null;
  refresh();
}

function showList() {
  $('file-list').replaceChildren(...state.items[state.mode].map((item) => item.view.row));
}

// --- doing the work ---------------------------------------------------------------------

// Checks the form and returns how to lock each upload, or null if the user backed out.
async function planEncryption() {
  const format = $('format').value;
  if (state.lock === 'password') {
    const problem = filePassword.problem();
    if (problem) throw new Error(problem);
    await filePassword.settle();
    if (filePassword.weak && !(await confirmDialog(
      'This password is easy to guess',
      'An encrypted file can be attacked without limit by anyone who gets a copy, so a weak password is the weakest part of the whole thing. Use Generate for a strong one.',
      'Use it anyway',
    ))) return null;
    const password = filePassword.value;
    return {
      sealed: true,
      async fill(form, sealed) {
        form.append('format', format);
        form.append('session', sealed.id);
        form.append('password', await sealed.seal('password', password));
      },
    };
  }

  if (state.lock === 'new-key') {
    const name = $('key-name').value.trim();
    if (!name) throw new Error('Give the key a name.');
    const problem = keyPassword.problem();
    if (problem) throw new Error(problem);
    await keyPassword.settle();
    if (keyPassword.weak && !(await confirmDialog(
      'This password is easy to guess',
      'Anyone who gets a copy of your key file could try passwords without limit. Use Generate for a strong one.',
      'Use it anyway',
    ))) return null;
    $('go-note').textContent = 'Creating the key pair…';
    const password = keyPassword.value;
    const made = await withChannel(async (sealed) => {
      const reply = await post('/api/keys', {
        session: sealed.id,
        name,
        kind: $('key-kind').value,
        password: await sealed.seal('password', password),
      });
      return {
        publicText: reply.public_key,
        privateText: await sealed.open('private-key', reply.private_key),
      };
    });
    adoptNewKey(made);
  }

  if (!state.recipient) throw new Error('Choose the key to encrypt to.');
  const keyText = state.recipient.text;
  return {
    sealed: false, // encrypting to a public key sends nothing secret
    async fill(form) {
      form.append('format', format);
      form.append('public_key', new Blob([keyText], { type: 'application/json' }), 'key.fcpub');
    },
  };
}

async function planDecryption() {
  const password = $('unlock-password').value;
  if (!password) throw new Error('Enter the password.');
  const keyText = state.unlockKey && state.unlockKey.text;
  return {
    sealed: true,
    async fill(form, sealed) {
      form.append('session', sealed.id);
      form.append('password', await sealed.seal('password', password));
      if (keyText) {
        const sealedKey = await sealed.seal('private-key', keyText);
        form.append('key', new Blob([sealedKey]), 'key.fckey.sealed');
      }
    },
  };
}

async function processItem(item, mode, plan) {
  const working = mode === 'encrypt' ? 'Encrypting…' : 'Decrypting…';
  const stage = (text, progress) => {
    item.detail = text;
    updateItem(item, progress);
  };
  item.state = 'working';
  item.result = null;
  item.saved = false;
  stage('Starting…', 'busy');
  try {
    const limit = state.info.limits.max_upload_bytes;
    if (item.file.size > limit) {
      throw new ApiError(`Larger than this server accepts (${formatBytes(limit)}).`);
    }
    const send = async (sealed) => {
      const form = new FormData();
      form.append('file', item.file, item.file.name);
      await plan.fill(form, sealed);
      return upload(`/api/${mode}`, form, (fraction) => {
        if (fraction < 1) stage(`Uploading ${Math.round(fraction * 100)}%`, fraction);
        else stage(working, 'busy');
      });
    };
    const reply = plan.sealed ? await withChannel(send) : await send(null);
    stage('Receiving the result…', 'busy');
    const response = await request('/api/download', { token: reply.file.token });
    item.result = { name: reply.file.name, blob: await response.blob() };
    item.state = 'done';
  } catch (error) {
    item.state = 'failed';
    item.detail = error.message || 'Something went wrong.';
  }
  updateItem(item);
}

async function go() {
  if (state.busy) return;
  hideError();
  const mode = state.mode;
  const waiting = () => state.items[mode].filter((item) => item.state === 'ready' || item.state === 'failed');
  if (!waiting().length) return;
  state.busy = true;
  refresh();
  try {
    const plan = mode === 'encrypt' ? await planEncryption() : await planDecryption();
    if (plan) {
      for (const item of waiting()) {
        $('go-note').textContent = `Working on ${item.file.name}…`;
        await processItem(item, mode, plan);
      }
    }
  } catch (error) {
    showError(error.message || 'Something went wrong.');
  }
  state.busy = false;
  $('go-note').textContent = '';
  refresh();
}

// --- keeping the page in step with the state --------------------------------------------

function setMode(mode) {
  state.mode = mode;
  for (const button of document.querySelectorAll('[data-mode]')) {
    button.setAttribute('aria-selected', String(button.dataset.mode === mode));
  }
  $('encrypt-options').hidden = mode !== 'encrypt';
  $('decrypt-options').hidden = mode !== 'decrypt';
  $('drop-title').textContent = mode === 'encrypt' ? 'Drop files to encrypt' : 'Drop encrypted files';
  hideError();
  showList();
  refresh();
}

function setLock(lock) {
  state.lock = lock;
  for (const button of document.querySelectorAll('[data-lock]')) {
    button.setAttribute('aria-checked', String(button.dataset.lock === lock));
  }
  for (const name of ['password', 'new-key', 'public-key']) $(`lock-${name}`).hidden = name !== lock;
  refresh();
}

function showFormat() {
  const format = state.info.formats.find((item) => item.id === $('format').value);
  $('format-summary').textContent = format.summary;
  $('format-details').textContent = format.details
    + (format.opens_with ? ` Opens without FileCrypt: ${format.opens_with}` : '');
  for (const button of document.querySelectorAll('[data-lock]')) {
    button.disabled = !format.supports_keys && button.dataset.lock !== 'password';
  }
  $('lock-note').hidden = format.supports_keys;
  $('lock-note').textContent = `${format.name} files can only be locked with a password.`;
  if (!format.supports_keys && state.lock !== 'password') setLock('password');
}

function showKeyKind() {
  const kind = state.info.key_kinds.find((item) => item.id === $('key-kind').value);
  $('key-kind-summary').textContent = `${kind.algorithms}. ${kind.summary}`;
}

function refresh() {
  if (!state.info) return;
  const items = state.items[state.mode];
  const waiting = items.filter((item) => item.state === 'ready' || item.state === 'failed').length;
  const verb = state.mode === 'encrypt' ? 'Encrypt' : 'Decrypt';
  const go_ = $('go');
  go_.textContent = waiting > 1 ? `${verb} ${waiting} files` : waiting === 1 ? `${verb} 1 file` : verb;
  go_.disabled = state.busy || waiting === 0;
  for (const button of document.querySelectorAll('[data-mode]')) button.disabled = state.busy;
  const unsaved = items.filter((item) => item.state === 'done' && !item.saved).length;
  $('list-actions').hidden = items.length === 0;
  $('save-all').hidden = unsaved < 2;
  $('clear').disabled = state.busy;
}

function hasUnsaved() {
  if (state.newKey && !state.newKey.saved) return true;
  return [...state.items.encrypt, ...state.items.decrypt].some((item) => item.state === 'done' && !item.saved);
}

// --- start ------------------------------------------------------------------------------

let filePassword, keyPassword;

async function connect() {
  const dot = $('status-dot');
  $('status-retry').hidden = true;
  dot.className = 'dot';
  $('status-text').textContent = 'Opening a sealed channel…';
  try {
    await channel();
    dot.className = 'dot ok';
    const where = state.info.connection.tls ? 'over HTTPS' : 'on this computer';
    $('status-text').textContent = `Sealed channel open ${where} · ${state.info.channel.algorithms}`;
  } catch (error) {
    dot.className = 'dot bad';
    $('status-text').textContent = `No sealed channel: ${error.message}`;
    $('status-retry').hidden = false;
  }
}

async function start() {
  try {
    state.info = await (await request('/api/info')).json();
  } catch (error) {
    $('status-dot').className = 'dot bad';
    $('status-text').textContent = error.message;
    return;
  }
  const { info } = state;
  for (const format of info.formats) $('format').add(new Option(format.name, format.id));
  for (const kind of info.key_kinds.filter((item) => item.creatable)) {
    $('key-kind').add(new Option(kind.label, kind.id));
  }
  $('drop-hint').textContent = `Up to ${formatBytes(info.limits.max_upload_bytes)} per file. Any kind of file.`;
  $('about-connection').textContent = info.connection.tls
    ? 'an HTTPS connection'
    : 'a connection that never leaves this computer';
  $('about-ttl').textContent = String(Math.round(info.limits.result_ttl / 60));

  filePassword = passwordField('password');
  keyPassword = passwordField('key-password');
  const unlockPassword = passwordField('unlock-password');
  for (const field of [filePassword, keyPassword, unlockPassword]) field.onEnter(go);

  for (const button of document.querySelectorAll('[data-mode]')) {
    button.addEventListener('click', () => setMode(button.dataset.mode));
  }
  for (const button of document.querySelectorAll('[data-lock]')) {
    button.addEventListener('click', () => setLock(button.dataset.lock));
  }
  $('format').addEventListener('change', showFormat);
  $('key-kind').addEventListener('change', showKeyKind);
  $('key-name').addEventListener('input', refresh);
  $('unlock-password').addEventListener('input', refresh);
  $('go').addEventListener('click', go);
  $('status-retry').addEventListener('click', connect);

  // Files: the picker, and drag and drop.
  const drop = $('drop');
  $('choose').addEventListener('click', () => $('file-input').click());
  $('file-input').addEventListener('change', (event) => {
    addFiles([...event.target.files]);
    event.target.value = '';
  });
  for (const type of ['dragenter', 'dragover']) {
    drop.addEventListener(type, (event) => {
      event.preventDefault();
      drop.classList.add('over');
    });
  }
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (event) => {
    event.preventDefault();
    drop.classList.remove('over');
    const files = [];
    let folders = 0;
    for (const entry of event.dataTransfer.items) {
      if (entry.kind !== 'file') continue;
      const handle = entry.webkitGetAsEntry && entry.webkitGetAsEntry();
      if (handle && handle.isDirectory) folders += 1;
      else files.push(entry.getAsFile());
    }
    addFiles(files.filter(Boolean));
    if (folders) showError('Folders cannot be added here. Add the files inside, or zip the folder first.');
  });
  // A file dropped beside the drop zone must not make the browser navigate to it.
  for (const type of ['dragover', 'drop']) {
    window.addEventListener(type, (event) => event.preventDefault());
  }

  $('clear').addEventListener('click', () => {
    for (const item of [...state.items[state.mode]]) if (item.state !== 'working') removeItem(item);
  });
  $('save-all').addEventListener('click', () => {
    for (const item of state.items[state.mode]) if (item.state === 'done' && !item.saved) saveItem(item);
  });

  // Keys.
  $('public-key-choose').addEventListener('click', () => $('public-key-input').click());
  $('public-key-input').addEventListener('change', async (event) => {
    const [file] = event.target.files;
    event.target.value = '';
    if (!file) return;
    hideError();
    try {
      const document_ = await readKeyFile(file);
      setRecipient({ text: publicPart(document_), details: describeKey(document_) });
    } catch (error) {
      showError(error.message);
    }
  });
  $('unlock-key-choose').addEventListener('click', () => $('unlock-key-input').click());
  $('unlock-key-input').addEventListener('change', async (event) => {
    const [file] = event.target.files;
    event.target.value = '';
    if (!file) return;
    hideError();
    try {
      const document_ = await readKeyFile(file);
      if (document_.filecrypt !== 'private-key') {
        throw new Error('That is a public key. Decrypting needs the private key file (.fckey).');
      }
      setUnlockKey({ text: JSON.stringify(document_), details: describeKey(document_) });
    } catch (error) {
      showError(error.message);
    }
  });
  $('unlock-key-remove').addEventListener('click', () => setUnlockKey(null));
  $('save-private').addEventListener('click', () => {
    const key = state.newKey;
    saveBlob(new Blob([key.privateText], { type: 'application/json' }), `${fileSafe(key.details.name)}.fckey`);
    key.saved = true;
    $('keys-saved').hidden = false;
  });
  $('save-public').addEventListener('click', () => {
    const key = state.newKey;
    saveBlob(new Blob([key.publicText], { type: 'application/json' }), `${fileSafe(key.details.name)}.fcpub`);
  });

  window.addEventListener('beforeunload', (event) => {
    if (hasUnsaved()) event.preventDefault();
  });

  showFormat();
  showKeyKind();
  setMode('encrypt');
  setLock('password');
  await connect();
}

start();
