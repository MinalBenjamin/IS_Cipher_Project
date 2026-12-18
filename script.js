/* ============================================
   Constants
   ============================================ */
const ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"; // no J
let currentMode = 'encrypt';

/* ============================================
   Core cipher logic
   ============================================ */
function buildGrid(keyword) {
  const cleaned = keyword.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  const seen = new Set();
  const chars = [];

  for (const ch of cleaned) {
    if (!seen.has(ch)) { seen.add(ch); chars.push(ch); }
  }
  for (const ch of ALPHABET) {
    if (!seen.has(ch)) { seen.add(ch); chars.push(ch); }
  }

  const grid = [];
  for (let r = 0; r < 5; r++) grid.push(chars.slice(r * 5, r * 5 + 5));
  return grid;
}

function findPos(grid, ch) {
  for (let r = 0; r < 5; r++)
    for (let c = 0; c < 5; c++)
      if (grid[r][c] === ch) return { r, c };
  return null;
}

function preprocess(text) {
  const s = text.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  const pairs = [];
  let i = 0;

  while (i < s.length) {
    const a = s[i];
    if (i + 1 >= s.length) {
      pairs.push(a + (a === 'X' ? 'Q' : 'X'));
      i += 1;
    } else {
      const b = s[i + 1];
      if (a === b) {
        pairs.push(a + (a === 'X' ? 'Q' : 'X'));
        i += 1;
      } else {
        pairs.push(a + b);
        i += 2;
      }
    }
  }
  return pairs;
}

function encryptPair(pair, grid) {
  const p1 = findPos(grid, pair[0]);
  const p2 = findPos(grid, pair[1]);
  if (p1.r === p2.r) return grid[p1.r][(p1.c + 1) % 5] + grid[p2.r][(p2.c + 1) % 5];
  if (p1.c === p2.c) return grid[(p1.r + 1) % 5][p1.c] + grid[(p2.r + 1) % 5][p2.c];
  return grid[p1.r][p2.c] + grid[p2.r][p1.c];
}

function decryptPair(pair, grid) {
  const p1 = findPos(grid, pair[0]);
  const p2 = findPos(grid, pair[1]);
  if (p1.r === p2.r) return grid[p1.r][(p1.c + 4) % 5] + grid[p2.r][(p2.c + 4) % 5];
  if (p1.c === p2.c) return grid[(p1.r + 4) % 5][p1.c] + grid[(p2.r + 4) % 5][p2.c];
  return grid[p1.r][p2.c] + grid[p2.r][p1.c];
}

function encrypt(text, grid) {
  return preprocess(text).map(p => encryptPair(p, grid)).join('');
}

function decrypt(text, grid) {
  const s = text.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  let out = '';
  for (let i = 0; i < s.length; i += 2) {
    out += decryptPair(s[i] + (s[i + 1] || 'X'), grid);
  }
  return cleanup(out);
}

function cleanup(text) {
  let s = text;
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 1; i < s.length - 1; i++) {
      if (s[i] === 'X' && s[i - 1] === s[i + 1]) {
        s = s.slice(0, i) + s.slice(i + 1);
        changed = true;
        break;
      }
    }
  }
  if (s.endsWith('X')) s = s.slice(0, -1);
  return s;
}

/* ============================================
   UI helpers
   ============================================ */
function updateCharCount() {
  const n = document.getElementById('input').value.length;
  document.getElementById('input-count').textContent = `${n} char${n === 1 ? '' : 's'}`;
}

function setMode(mode) {
  currentMode = mode;

  const toggle = document.getElementById('mode-toggle');
  const buttons = document.querySelectorAll('.mode-btn');
  buttons.forEach(b => b.classList.toggle('active', b.dataset.mode === mode));
  toggle.classList.toggle('decrypt', mode === 'decrypt');

  const inputLabel = document.getElementById('input-label');
  const outputLabel = document.getElementById('output-label');
  const processLabel = document.getElementById('process-label');
  const input = document.getElementById('input');
  const output = document.getElementById('output');

  if (mode === 'encrypt') {
    inputLabel.textContent = 'Plaintext';
    outputLabel.textContent = 'Ciphertext';
    processLabel.textContent = 'Encrypt Text';
    input.placeholder = 'Enter text to encrypt...';
    output.placeholder = 'Ciphertext appears here...';
  } else {
    inputLabel.textContent = 'Ciphertext';
    outputLabel.textContent = 'Plaintext';
    processLabel.textContent = 'Decrypt Text';
    input.placeholder = 'Enter text to decrypt...';
    output.placeholder = 'Plaintext appears here...';
  }

  output.value = '';
}

function processText() {
  const grid = buildGrid(document.getElementById('keyword').value);
  const input = document.getElementById('input').value;
  const output = document.getElementById('output');

  output.value = currentMode === 'encrypt'
    ? encrypt(input, grid)
    : decrypt(input, grid);
}

function copyOutput() {
  const output = document.getElementById('output');
  if (!output.value) return;

  navigator.clipboard.writeText(output.value).then(() => {
    const btn = document.getElementById('copy-btn');
    btn.classList.add('copied');
    btn.textContent = 'Copied!';
    setTimeout(() => {
      btn.classList.remove('copied');
      btn.textContent = 'Copy';
    }, 1500);
  });
}

/* ============================================
   Navigation
   ============================================ */
function switchView(viewName) {
  document.querySelectorAll('.nav-tab').forEach(tab => {
    const isActive = tab.dataset.view === viewName;
    tab.classList.toggle('active', isActive);
    tab.setAttribute('aria-selected', String(isActive));
  });

  document.querySelectorAll('.view').forEach(v => {
    v.classList.toggle('active', v.id === `view-${viewName}`);
  });

  window.scrollTo(0, 0);
}

/* ============================================
   Init
   ============================================ */
document.addEventListener('DOMContentLoaded', () => {
  // Top nav tabs
  document.querySelectorAll('.nav-tab').forEach(tab => {
    tab.addEventListener('click', () => switchView(tab.dataset.view));
  });

  // Mode toggle (encrypt / decrypt)
  document.querySelectorAll('.mode-btn').forEach(btn => {
    btn.addEventListener('click', () => setMode(btn.dataset.mode));
  });

  // Process button
  document.getElementById('process-btn').addEventListener('click', processText);

  // Ctrl/Cmd + Enter
  document.getElementById('input').addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      processText();
    }
  });

  // Live char count
  document.getElementById('input').addEventListener('input', updateCharCount);

  // Copy button
  document.getElementById('copy-btn').addEventListener('click', copyOutput);

  // Init state
  updateCharCount();
  setMode('encrypt');
});