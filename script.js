/* ============================================
   Constants & state
   ============================================ */
const ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"; // no J
let currentMode = 'encrypt';
let lastPairs = []; // [{ in: 'IN', out: 'GA' }, ...]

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
   Grid rendering & pair highlighting
   ============================================ */
function renderGrid(grid) {
  const el = document.getElementById('grid');
  el.innerHTML = '';

  for (let r = 0; r < 5; r++) {
    for (let c = 0; c < 5; c++) {
      const cell = document.createElement('div');
      cell.className = 'grid-cell';
      const ch = grid[r][c];

      if (ch === 'I') {
        cell.classList.add('ij');
        cell.textContent = 'I/J';
      } else {
        cell.textContent = ch;
      }
      el.appendChild(cell);
    }
  }
}

function refreshGrid() {
  const grid = buildGrid(document.getElementById('keyword').value);
  renderGrid(grid);
  return grid;
}

function clearHighlights() {
  document.querySelectorAll('#grid .grid-cell').forEach(c =>
    c.classList.remove('hl-in', 'hl-out')
  );
}

function highlightPair(index) {
  const grid = buildGrid(document.getElementById('keyword').value);
  const cells = document.querySelectorAll('#grid .grid-cell');

  clearHighlights();

  document.querySelectorAll('.pair-chip').forEach((chip, i) =>
    chip.classList.toggle('active', i === index)
  );

  const p = lastPairs[index];
  if (!p) return;

  const mark = (letters, cls) => {
    letters.split('').forEach(ch => {
      const pos = findPos(grid, ch);
      if (pos) cells[pos.r * 5 + pos.c].classList.add(cls);
    });
  };

  mark(p.in, 'hl-in');
  mark(p.out, 'hl-out');
}

function renderPairs() {
  const strip = document.getElementById('pair-strip');
  strip.innerHTML = '';
  if (!lastPairs.length) return;

  lastPairs.forEach((p, i) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'pair-chip';
    btn.innerHTML = `<span>${p.in}</span><span class="arrow">→</span><span>${p.out}</span>`;
    btn.addEventListener('click', () => highlightPair(i));
    strip.appendChild(btn);
  });

  highlightPair(0);
}

/* ============================================
   Tool actions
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
  lastPairs = [];
  renderPairs();
  clearHighlights();
}

function processText() {
  const grid = refreshGrid();
  const input = document.getElementById('input').value;
  const output = document.getElementById('output');
  lastPairs = [];

  if (currentMode === 'encrypt') {
    const pairs = preprocess(input);
    const outs = [];

    pairs.forEach(pair => {
      const out = encryptPair(pair, grid);
      outs.push(out);
      lastPairs.push({ in: pair, out });
    });

    output.value = outs.join('');
  } else {
    const s = input.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
    const outs = [];

    for (let i = 0; i < s.length; i += 2) {
      const pair = s[i] + (s[i + 1] || 'X');
      const out = decryptPair(pair, grid);
      outs.push(out);
      lastPairs.push({ in: pair, out });
    }

    output.value = cleanup(outs.join(''));
  }

  renderPairs();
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

  // Ctrl/Cmd + Enter inside input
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

  // Keyword changes → rebuild grid, keep demo in sync
  document.getElementById('keyword').addEventListener('input', () => {
    refreshGrid();
    if (document.getElementById('output').value) {
      processText(); // re-run so chips + highlights match the new grid
    } else {
      lastPairs = [];
      renderPairs();
      clearHighlights();
    }
  });

  // Initial state + pre-run demo so the matrix tracing is visible immediately
  updateCharCount();
  setMode('encrypt');
  processText();
});
