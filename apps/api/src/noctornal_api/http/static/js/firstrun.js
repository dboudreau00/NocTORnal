/* First run: credentials, QR and TOTP, and the administrator's first sign-in. */

import { $, ApiError, clear, el, setMsg, show } from './core.js';
import { api, csrfCookie, fail, inlineProblem } from './api.js';
import { banner } from './failures.js';
import { startApp } from './signin.js';
import { cssVar } from './sociogram.js';
import { initSession, renderRecoveryCodes } from './session.js';

/* --- first run ---------------------------------------------------------
 *
 * While `iam.app_user` is empty the server's /setup/first-admin door is open. The card is
 * convenience only: the emptiness gate lives server-side, under an advisory lock, so nothing
 * here is load-bearing for safety.
 */
export async function probeFirstRun() {
  let body;
  try {
    body = await api('/setup/status');
  } catch (_err) {
    return; // the sign-in form is the right fallback for every failure
  }
  if (!body.needs_setup) return;
  show($('login-form'), false);
  /* A deployment that wants the operator to prove they hold its setup token says so. In
     production with no token configured there is no web first run, so it never reports
     needs_setup and this card is never reached. */
  show($('setup-token-field'), !!body.setup_token_required);
  show($('setup-form'), true);
  $('setup-email').focus();
}

/* --- the one-time credential card --------------------------------------
 *
 * Used by first run and by Admin (a new analyst, a re-enrolled authenticator). The card draws
 * the enrolment URI as a QR code, groups the secret in fours for the manual path, and can check
 * a code from the app against the secret on this computer, so a mistyped secret is found while
 * it can be fixed.
 */

/** QR code (ISO/IEC 18004), byte mode, error correction level M, for the enrolment URI.
 *  Written here because the console loads no third-party script (`script-src 'self'`). One
 *  function so `test_ui_first_run_session.py` can lift it out and hold its output to the
 *  `qrcode` package's, module for module, for every mask. Returns {version, size, mask, modules}
 *  with `modules` as rows of '0'/'1', or null when the text does not fit version 40.
 *  `forceMask` is for that test; the console lets the penalty rules choose. */
function qrMatrix(text, forceMask) {
  /* Error-correction codewords per block, and blocks, for level M,
     versions 1 to 40 (ISO/IEC 18004 table 9). */
  const ECC = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24,
    28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    28, 28, 28, 28, 28, 28, 28];
  const BLOCKS = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13,
    14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40,
    43, 45, 47, 49];
  const bytes = Array.from(new TextEncoder().encode(String(text)));
  const rawModules = (v) => {
    let r = (16 * v + 128) * v + 64;
    if (v >= 2) {
      const n = Math.floor(v / 7) + 2;
      r -= (25 * n - 10) * n - 55;
      if (v >= 7) r -= 36;
    }
    return r;
  };
  const dataCodewords = (v) =>
    Math.floor(rawModules(v) / 8) - ECC[v - 1] * BLOCKS[v - 1];
  let version = 0;
  for (let v = 1; v <= 40 && !version; v++) {
    if (4 + (v <= 9 ? 8 : 16) + 8 * bytes.length <= dataCodewords(v) * 8) {
      version = v;
    }
  }
  if (!version) return null;

  /* The bit stream: mode, length, bytes, terminator, then pad codewords. */
  const bits = [];
  const put = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  put(4, 4);
  put(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) put(b, 8);
  const capacity = dataCodewords(version) * 8;
  put(0, Math.min(4, capacity - bits.length));
  put(0, (8 - bits.length % 8) % 8);
  for (let pad = 0xEC; bits.length < capacity; pad ^= 0xEC ^ 0x11) put(pad, 8);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    data.push(b);
  }

  /* Reed-Solomon over GF(256), primitive polynomial 0x11D. */
  const EXP = new Array(512);
  const LOG = new Array(256);
  for (let i = 0, x = 1; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11D;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  const mul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
  const ecLen = ECC[version - 1];
  const nBlocks = BLOCKS[version - 1];
  let gen = [1];
  for (let i = 0; i < ecLen; i++) {
    const next = new Array(gen.length + 1).fill(0);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= mul(gen[j], EXP[i]);
    }
    gen = next;
  }
  const ecOf = (block) => {
    const rem = new Array(ecLen).fill(0);
    for (const b of block) {
      const f = b ^ rem.shift();
      rem.push(0);
      for (let j = 0; j < ecLen; j++) rem[j] ^= mul(gen[j + 1], f);
    }
    return rem;
  };
  const rawCodewords = Math.floor(rawModules(version) / 8);
  const shortLen = Math.floor(rawCodewords / nBlocks);
  const nShort = nBlocks - rawCodewords % nBlocks;
  const blocks = [];
  for (let i = 0, k = 0; i < nBlocks; i++) {
    const n = shortLen - ecLen + (i < nShort ? 0 : 1);
    const d = data.slice(k, k + n);
    k += n;
    blocks.push({ d, e: ecOf(d) });
  }
  const codewords = [];
  for (let i = 0; i <= shortLen - ecLen; i++) {
    for (const b of blocks) if (i < b.d.length) codewords.push(b.d[i]);
  }
  for (let i = 0; i < ecLen; i++) for (const b of blocks) codewords.push(b.e[i]);

  /* Function patterns first, so the data placement can skip them. */
  const size = version * 4 + 17;
  const mod = [];
  const fn = [];
  for (let y = 0; y < size; y++) {
    mod.push(new Array(size).fill(false));
    fn.push(new Array(size).fill(false));
  }
  const setF = (x, y, dark) => { mod[y][x] = dark; fn[y][x] = true; };
  for (let i = 0; i < size; i++) {
    setF(6, i, i % 2 === 0);
    setF(i, 6, i % 2 === 0);
  }
  const finder = (cx, cy) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const x = cx + dx;
        const y = cy + dy;
        if (x < 0 || y < 0 || x >= size || y >= size) continue;
        const d = Math.max(Math.abs(dx), Math.abs(dy));
        setF(x, y, d !== 2 && d !== 4);
      }
    }
  };
  finder(3, 3);
  finder(size - 4, 3);
  finder(3, size - 4);
  if (version > 1) {
    const n = Math.floor(version / 7) + 2;
    const step = version === 32
      ? 26 : Math.ceil((version * 4 + 4) / (n * 2 - 2)) * 2;
    const pos = [6];
    for (let p = size - 7; pos.length < n; p -= step) pos.splice(1, 0, p);
    for (let i = 0; i < n; i++) {
      for (let j = 0; j < n; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === n - 1)
            || (i === n - 1 && j === 0)) continue;
        for (let dy = -2; dy <= 2; dy++) {
          for (let dx = -2; dx <= 2; dx++) {
            setF(pos[i] + dx, pos[j] + dy,
                 Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
          }
        }
      }
    }
  }
  const drawFormat = (mask) => {
    const info = mask;              // level M is 00 in the top two bits
    let rem = info;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const fmt = ((info << 10) | rem) ^ 0x5412;
    const bit = (i) => ((fmt >>> i) & 1) === 1;
    for (let i = 0; i <= 5; i++) setF(8, i, bit(i));
    setF(8, 7, bit(6));
    setF(8, 8, bit(7));
    setF(7, 8, bit(8));
    for (let i = 9; i < 15; i++) setF(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) setF(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) setF(8, size - 15 + i, bit(i));
    setF(8, size - 8, true);
  };
  drawFormat(0);
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1F25);
    const ver = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const dark = ((ver >>> i) & 1) === 1;
      const a = size - 11 + i % 3;
      const b = Math.floor(i / 3);
      setF(a, b, dark);
      setF(b, a, dark);
    }
  }

  /* Data, in the two-column zigzag from the bottom right. */
  const total = codewords.length * 8;
  for (let right = size - 1, i = 0; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let vert = 0; vert < size; vert++) {
      const y = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        if (!fn[y][x] && i < total) {
          mod[y][x] = ((codewords[i >>> 3] >>> (7 - (i & 7))) & 1) === 1;
          i++;
        }
      }
    }
  }

  const MASKS = [
    (x, y) => (x + y) % 2 === 0,
    (x, y) => y % 2 === 0,
    (x, _y) => x % 3 === 0,
    (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
    (x, y) => (x * y) % 2 + (x * y) % 3 === 0,
    (x, y) => ((x * y) % 2 + (x * y) % 3) % 2 === 0,
    (x, y) => ((x + y) % 2 + (x * y) % 3) % 2 === 0,
  ];
  const applyMask = (m) => {
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (!fn[y][x] && MASKS[m](x, y)) mod[y][x] = !mod[y][x];
      }
    }
  };
  /* The standard's four penalty rules: long runs, 2x2 blocks, finder
     look-alikes, and dark/light imbalance. Only scan quality rides on
     them; every mask decodes. */
  const penalty = () => {
    let p = 0;
    const lines = (get) => {
      for (let a = 0; a < size; a++) {
        let run = 1;
        for (let b = 1; b <= size; b++) {
          if (b < size && get(a, b) === get(a, b - 1)) { run++; continue; }
          if (run >= 5) p += run - 2;
          run = 1;
        }
        const light = (from, to) => {
          for (let k = from; k < to; k++) {
            if (k >= 0 && k < size && get(a, k)) return false;
          }
          return true;
        };
        for (let b = 0; b + 7 <= size; b++) {
          if (get(a, b) && !get(a, b + 1) && get(a, b + 2) && get(a, b + 3)
              && get(a, b + 4) && !get(a, b + 5) && get(a, b + 6)
              && (light(b - 4, b) || light(b + 7, b + 11))) p += 40;
        }
      }
    };
    lines((a, b) => mod[a][b]);
    lines((a, b) => mod[b][a]);
    let dark = 0;
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (mod[y][x]) dark++;
        if (x + 1 < size && y + 1 < size && mod[y][x] === mod[y][x + 1]
            && mod[y][x] === mod[y + 1][x] && mod[y][x] === mod[y + 1][x + 1]) {
          p += 3;
        }
      }
    }
    const cells = size * size;
    return p + (Math.ceil(Math.abs(dark * 20 - cells * 10) / cells) - 1) * 10;
  };
  let mask = Number.isInteger(forceMask) && forceMask >= 0 && forceMask < 8
    ? forceMask : -1;
  if (mask < 0) {
    let best = Infinity;
    for (let m = 0; m < 8; m++) {
      applyMask(m);
      drawFormat(m);
      const score = penalty();
      if (score < best) { best = score; mask = m; }
      applyMask(m);
    }
  }
  applyMask(mask);
  drawFormat(mask);
  return {
    version, size, mask,
    modules: mod.map((row) => row.map((c) => (c ? '1' : '0')).join('')),
  };
}

/** Paint a QR code on a canvas: dark modules on a light ground with the
 *  four-module quiet zone, from theme tokens. Dark on light whatever the
 *  theme, because several authenticator scanners do not read an inverted
 *  code. Four backing pixels a module, so a high-density display doubles
 *  it cleanly under `image-rendering: pixelated`. */
function drawQr(canvas, text) {
  const q = qrMatrix(text);
  const ctx = q && canvas.getContext ? canvas.getContext('2d') : null;
  if (!ctx) return false;
  const quiet = 4;
  const px = 4;
  const n = q.size + quiet * 2;
  canvas.width = n * px;
  canvas.height = n * px;
  ctx.fillStyle = cssVar('--text-primary');
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = cssVar('--void');
  q.modules.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) {
      if (row[x] === '1') ctx.fillRect((x + quiet) * px, (y + quiet) * px, px, px);
    }
  });
  return true;
}

/** RFC 4648 base32 to bytes, ignoring case, spaces, dashes and padding;
 *  null for any other character. */
function base32Bytes(s) {
  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const out = [];
  let buf = 0;
  let n = 0;
  for (const ch of String(s).toUpperCase().replace(/[\s=-]/g, '')) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) return null;
    buf = ((buf << 5) | v) & 0xFFFF;
    n += 5;
    if (n >= 8) {
      out.push((buf >>> (n - 8)) & 0xFF);
      n -= 8;
    }
  }
  return new Uint8Array(out);
}

/** The RFC 6238 codes (SHA-1, 30 s, six digits, as `security/totp.py`) for the steps within
 *  `drift` of `atMs`, computed here so a code can be checked against a secret without sending
 *  anything anywhere, and without counting toward the account's lockout as a failed sign-in
 *  does. Null when this browser has no Web Crypto (it needs HTTPS or localhost); the caller
 *  then lets the server decide. */
async function totpCodes(secret, atMs, drift) {
  const key = base32Bytes(secret);
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!key || !key.length || !subtle) return null;
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-1' },
                                   false, ['sign']);
  const step = Math.floor(atMs / 1000 / 30);
  const codes = [];
  for (let d = -drift; d <= drift; d++) {
    const msg = new Uint8Array(8);
    let c = step + d;
    for (let i = 7; i >= 0; i--) { msg[i] = c % 256; c = Math.floor(c / 256); }
    const mac = new Uint8Array(await subtle.sign('HMAC', k, msg));
    const off = mac[mac.length - 1] & 0x0F;
    const bin = ((mac[off] & 0x7F) * 16777216) + (mac[off + 1] << 16)
      + (mac[off + 2] << 8) + mac[off + 3];
    codes.push(String(bin % 1000000).padStart(6, '0'));
  }
  return codes;
}

/* The server accepts the current 30-second step and one either side (`security/totp.py`,
   docs/05); a wider local window would pass codes the server refuses. */
const TOTP_SERVER_DRIFT = 1;

const TOTP_LOOK_AROUND = 10;   // five minutes either way, to name a skew

/** Where `code` falls against `secret` at `atMs`, in 30-second steps: 0 is now, and anything
 *  within TOTP_SERVER_DRIFT the server also accepts; a larger number means the secret is right
 *  and a clock is off by that many steps. Null when it matches nothing in the ten minutes
 *  around now (a wrong secret or a mistyped code), undefined when this browser cannot compute
 *  codes. A code that matches twice takes the nearer step. */
async function totpStepOffset(secret, code, atMs) {
  const codes = await totpCodes(secret, atMs, TOTP_LOOK_AROUND);
  if (!codes) return undefined;
  let best = null;
  codes.forEach((c, i) => {
    const off = i - TOTP_LOOK_AROUND;
    if (c === code && (best === null || Math.abs(off) < Math.abs(best))) best = off;
  });
  return best;
}

/** What a skewed code means, in words: whose clock is ahead, by roughly
 *  how much, and what to do about it. */
function totpSkewText(offset) {
  const secs = Math.abs(offset) * 30;
  const size = secs < 90 ? 'about ' + secs + ' seconds'
    : 'about ' + Math.round(secs / 60) + ' minutes';
  return 'That code is right for this secret, but for a time ' + size + ' '
    + (offset > 0 ? 'ahead of' : 'behind') + ' this computer\'s clock, and '
    + 'the server allows only 30 seconds either way. Set the phone (or this '
    + 'computer) to take its time automatically, then use the new code.';
}

/** A visible Copy button for this card (the hover-only glyph `copyable`
 *  draws elsewhere was invisible here). When the clipboard refuses, as it
 *  does over plain HTTP or in some remote desktops, the value is SELECTED
 *  instead, so Ctrl+C still works and the secret is never unreachable. */
export function credCopyButton(value, node, label, text) {
  const idle = text || 'Copy';
  const btn = el('button', 'copy-btn', idle);
  btn.type = 'button';
  btn.setAttribute('aria-label', label);
  btn.title = label;
  btn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(value);
      btn.textContent = 'Copied';
      btn.classList.add('is-ok');
      setTimeout(() => { btn.textContent = idle; btn.classList.remove('is-ok'); },
                 1500);
    } catch (_e) {
      const sel = window.getSelection();
      if (sel) sel.selectAllChildren(node);
      btn.textContent = 'Selected: press Ctrl+C';
    }
  });
  return btn;
}

/** One labelled value with its Copy button. `shown` is what is displayed
 *  (the secret in groups of four), `value` what is copied (the secret as
 *  issued, which is what an authenticator's paste field wants). */
export function credRow(label, value, shown, extraClass) {
  const row = el('div', 'field');
  row.appendChild(el('span', 'label', label));
  const line = el('span', 'copyable');
  const v = el('span', 'mono creds-value' + (extraClass ? ' ' + extraClass : ''),
               shown || value);
  line.appendChild(v);
  line.appendChild(credCopyButton(value, v, 'Copy ' + label.toLowerCase()));
  row.appendChild(line);
  return row;
}

/** Local check of a code against the card's secret, for an administrator
 *  enrolling an analyst in person: "does their app say what this secret
 *  says?" answered without a sign-in attempt. */
function credCheckRow(secret) {
  const row = el('div', 'field');
  row.appendChild(el('span', 'label', 'Check a code from the app'));
  const line = el('div', 'creds-check');
  const input = el('input', 'mono');
  input.type = 'text';
  input.inputMode = 'numeric';
  input.maxLength = 6;
  input.autocomplete = 'off';
  input.setAttribute('aria-label', 'Six-digit code the authenticator app shows');
  const btn = el('button', 'btn small', 'Check');
  btn.type = 'button';
  const out = el('p', 'msg', '');
  out.hidden = true;
  btn.addEventListener('click', async () => {
    const code = input.value.replace(/\s+/g, '');
    /* Only a whole code is judged: a partial one would read as a mistyped secret. */
    if (!/^[0-9]{6}$/.test(code)) {
      out.className = 'msg warn';
      setMsg(out, 'Enter all six digits the app shows, then press Check.');
      input.focus();
      return;
    }
    const offset = await totpStepOffset(secret, code, Date.now());
    if (offset === undefined) {
      out.className = 'msg warn';
      setMsg(out, 'This browser cannot check codes itself (it needs HTTPS '
        + 'or localhost). The first sign-in will check it.');
    } else if (offset !== null && Math.abs(offset) <= TOTP_SERVER_DRIFT) {
      out.className = 'msg ok';
      setMsg(out, 'Matches. The app is set up correctly.');
    } else if (offset !== null) {
      out.className = 'msg warn';
      setMsg(out, totpSkewText(offset));
    } else {
      out.className = 'msg bad';
      setMsg(out, 'Does not match. The secret was probably mistyped: remove '
        + 'the entry from the app and scan the code again.');
    }
  });
  line.append(input, btn);
  row.append(line, out);
  row.appendChild(el('p', 'help', 'Checked on this computer. Nothing is sent, '
    + 'so a wrong code here counts toward no lockout.'));
  return row;
}

/** One-time credential block. Everything in it is ALSO selectable text:
 *  a copy button that fails (clipboard permissions, remote desktop) must
 *  never leave the secret unreachable. `opts.checkCode` (default true)
 *  adds the local code check; first run leaves it out because its sign-in
 *  step makes the same check. */
export function renderOneTimeCreds(box, creds, opts) {
  const o = opts || {};
  clear(box);
  const card = el('div', 'card stack creds');
  card.appendChild(el('p', 'req', 'Shown once: not recoverable'));
  if (creds.otpauth_uri) {
    const qr = el('div', 'creds-qr');
    const canvas = el('canvas');
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', 'QR code of the enrolment link. Scan it '
      + 'with your authenticator app.');
    if (drawQr(canvas, creds.otpauth_uri)) {
      qr.appendChild(canvas);
      qr.appendChild(el('p', 'help', 'Scan this with your authenticator app. '
        + 'Cannot scan? Type or paste the secret below instead.'));
      card.appendChild(qr);
    }
  }
  if (creds.totp_secret) {
    const grouped = String(creds.totp_secret).replace(/(.{4})/g, '$1 ').trim();
    card.appendChild(credRow('Authenticator secret', creds.totp_secret, grouped,
                             'creds-secret'));
  }
  if (creds.password) card.appendChild(credRow('Password', creds.password));
  if (creds.otpauth_uri) {
    const more = el('details', 'creds-uri');
    more.appendChild(el('summary', null, 'Enrolment link (otpauth URI)'));
    more.appendChild(credRow('Enrolment link', creds.otpauth_uri));
    card.appendChild(more);
  }
  /* Not a secret, and it stays on the account card, but shown here too: this is the moment an
     administrator puts the new analyst on a case. */
  if (creds.user_id) card.appendChild(credRow('Account id (not secret)', creds.user_id));
  if (creds.totp_secret && o.checkCode !== false) {
    card.appendChild(credCheckRow(creds.totp_secret));
  }
  if (creds.notice) card.appendChild(el('p', 'help', creds.notice));
  box.appendChild(card);
}

/* --- first run: the administrator's first sign-in -----------------------
 *
 * The generated password and TOTP secret stay (in memory, and on screen unless hidden) until the
 * account has signed in with them on this card, or the operator confirms a warning that says
 * what is lost; a reload asks first. Losing them leaves an administrator who can never sign in
 * and a first-run door closed for good. They never leave this page's memory for storage.
 */
const FIRST_RUN = { creds: null, hidden: false };

function guardFirstRun(event) {
  event.preventDefault();
  event.returnValue = '';
}

function showFirstRunCreds(on) {
  FIRST_RUN.hidden = !on;
  if (on && FIRST_RUN.creds) {
    renderOneTimeCreds($('setup-creds'), FIRST_RUN.creds, { checkCode: false });
  } else {
    clear($('setup-creds'));
  }
  show($('setup-hidden-note'), !on);
  $('setup-hide').textContent = on ? 'Hide from screen' : 'Show them again';
}

function forgetFirstRunSecrets() {
  FIRST_RUN.creds = null;
  FIRST_RUN.hidden = false;
  clear($('setup-creds'));
  $('setup-verify-password').value = '';
  $('setup-verify-code').value = '';
  setMsg($('setup-verify-error'), '');
  show($('setup-verify-force'), false);
  show($('setup-skip-confirm'), false);
  show($('setup-done'), false);
  window.removeEventListener('beforeunload', guardFirstRun);
}

async function verifyFirstRun(force) {
  const c = FIRST_RUN.creds;
  if (!c) return;
  const errBox = $('setup-verify-error');
  setMsg(errBox, '');
  show($('setup-verify-force'), false);
  const password = $('setup-verify-password').value.trim();
  const code = $('setup-verify-code').value.replace(/\s+/g, '');
  if (!password || !/^[0-9]{6}$/.test(code)) {
    setMsg(errBox, 'Enter the password and the six-digit code your app shows.');
    return;
  }
  if (c.password && password !== c.password) {
    setMsg(errBox, 'That is not the password shown above. Use its Copy '
      + 'button, or check what you saved: it is the one you will need.');
    return;
  }
  /* Checked here first, so a mistyped secret costs no failed sign-in. */
  let matchedHere = false;
  if (!force) {
    const offset = await totpStepOffset(c.totp_secret, code, Date.now());
    if (offset === null) {
      setMsg(errBox, 'That code does not match the secret above. Nothing was '
        + 'sent to the server, so no failed sign-in was counted. The secret '
        + 'in your app is most likely mistyped: remove that entry, scan the '
        + 'code again and use the new code. If this computer\'s clock is '
        + 'wrong, this check can be wrong too.');
      show($('setup-verify-force'), true);
      return;
    }
    if (offset !== undefined && Math.abs(offset) > TOTP_SERVER_DRIFT) {
      /* The secret is right; a clock is not. Sent as it is, the server
         would refuse it and count a failure. */
      setMsg(errBox, totpSkewText(offset) + ' Nothing was sent, so no '
        + 'failed sign-in was counted.');
      show($('setup-verify-force'), true);
      return;
    }
    matchedHere = offset !== undefined;
  }
  const btn = $('setup-verify-submit');
  btn.disabled = true;
  try {
    await api('/auth/login', {
      method: 'POST',
      json: { email: c.email, password, totp_code: code },
    });
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      setMsg(errBox, matchedHere
        ? 'The server refused the sign-in although the code matches the '
          + 'secret on this computer, so the server\'s clock probably '
          + 'disagrees with this one. An operator can confirm it with '
          + 'python scripts/bootstrap.py totp-diagnose. The password and '
          + 'secret stay here.'
        : 'The server refused the sign-in. Check the code and try again; '
          + 'five failures lock the account for 15 minutes.');
    } else {
      inlineProblem(errBox, err);
    }
    return;
  } finally {
    btn.disabled = false;
  }
  /* Proven: this account signs in with what was shown. Only now do the
     secrets leave the page. */
  forgetFirstRunSecrets();
  if (!csrfCookie()) {
    banner('Signed in, but the browser refused the session cookie',
      'The password and authenticator work. This console is served over '
      + 'plain HTTP from an address that is not localhost, so the browser '
      + 'refused the Secure session cookies and holds no session. Serve it '
      + 'over HTTPS or reach it at localhost, then sign in.', 'warn');
    show($('login-form'), true);
    return;
  }
  /* The recovery codes the sign-in form mentions, issued now because a
     sign-in this fresh satisfies the step-up the route demands. */
  let out = null;
  try {
    out = await api('/auth/recovery-codes', { method: 'POST' });
  } catch (err) {
    if (!(err && err.handled)) {
      banner('Recovery codes were not issued',
        (err instanceof ApiError ? (err.detail || err.title) : String(err))
        + ' Generate them from Account (your name, top right).', 'warn');
    }
  }
  if (out && Array.isArray(out.codes)) {
    renderRecoveryCodes($('setup-codes-list'), out.codes, out.note);
    show($('setup-codes'), true);
    $('setup-enter').focus();
    return;
  }
  try { await startApp(); } catch (err) { fail(err); }
}

export function initSetup() {
  initSession();
  $('setup-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    setMsg($('setup-error'), '');
    $('setup-submit').disabled = true;
    try {
      const token = $('setup-token').value.trim();
      const creds = await api('/setup/first-admin', {
        method: 'POST',
        headers: token ? { 'X-Setup-Token': token } : undefined,
        json: { email: $('setup-email').value.trim(),
                display_name: $('setup-name').value.trim() },
      });
      $('setup-token').value = '';        // never kept on the page
      FIRST_RUN.creds = creds;
      window.addEventListener('beforeunload', guardFirstRun);
      show($('setup-form'), false);
      showFirstRunCreds(true);
      $('setup-verify-email').value = creds.email;
      show($('setup-done'), true);
      $('login-email').value = creds.email;
      /* The heading, not the password field: focusing the field would
         scroll the code and the secret out of view. */
      $('setup-done-title').focus();
    } catch (err) {
      $('setup-submit').disabled = false;
      if (err instanceof ApiError) setMsg($('setup-error'), err.detail || err.title);
      else setMsg($('setup-error'), 'The request did not complete.');
    }
  });
  $('setup-hide').addEventListener('click', () => showFirstRunCreds(FIRST_RUN.hidden));
  $('setup-verify').addEventListener('submit', (e) => {
    e.preventDefault();
    verifyFirstRun(false);
  });
  $('setup-verify-force').addEventListener('click', () => verifyFirstRun(true));
  $('setup-skip').addEventListener('click', () => {
    show($('setup-skip-confirm'), true);
    $('setup-skip-keep').focus();
  });
  $('setup-skip-keep').addEventListener('click', () => {
    show($('setup-skip-confirm'), false);
    $('setup-skip').focus();
  });
  $('setup-skip-discard').addEventListener('click', () => {
    forgetFirstRunSecrets();
    show($('login-form'), true);
    $('login-password').focus();
  });
  $('setup-enter').addEventListener('click', async () => {
    clear($('setup-codes-list'));      // the codes leave with the card
    show($('setup-codes'), false);
    try { await startApp(); } catch (err) { fail(err); }
  });
}
