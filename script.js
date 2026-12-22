/* ============================================================
   Cipher Methods — 11 Ciphers + 2x2 & 3x3 Hill + Bitwise Viz
   ============================================================ */

const PLAYFAIR_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ";

let currentCipher = 'playfair';
let currentMode = 'encrypt';
let lastPairs = [];

/* ============================================================
   1. CORE CIPHER IMPLEMENTATIONS
   ============================================================ */

// --- Shift / Caesar / ROT13 ---
function shiftEncrypt(text, shift) {
  const s = ((shift % 26) + 26) % 26;
  return text.replace(/[a-z]/gi, ch => {
    const base = ch <= 'Z' ? 65 : 97;
    return String.fromCharCode(((ch.charCodeAt(0) - base + s) % 26) + base);
  });
}
function shiftDecrypt(text, shift) {
  return shiftEncrypt(text, -shift);
}

// --- Vigenère / Running Key ---
function vigTransform(text, key, dir) {
  const cleanKey = key.toUpperCase().replace(/[^A-Z]/g, '') || 'A';
  let ki = 0;
  return text.replace(/[a-z]/gi, ch => {
    const base = ch <= 'Z' ? 65 : 97;
    const p = ch.charCodeAt(0) - base;
    const k = cleanKey.charCodeAt(ki % cleanKey.length) - 65;
    ki++;
    const res = dir === 'enc' ? (p + k) % 26 : (p - k + 26) % 26;
    return String.fromCharCode(res + base);
  });
}

// --- Rail Fence ---
function railEncrypt(text, rails) {
  const n = Math.max(2, Math.min(10, parseInt(rails) || 3));
  if (n === 1) return text;
  const rows = Array.from({ length: n }, () => []);
  let r = 0, dir = 1;
  for (let i = 0; i < text.length; i++) {
    rows[r].push(text[i]);
    if (r === 0) dir = 1;
    else if (r === n - 1) dir = -1;
    r += dir;
  }
  return rows.map(row => row.join('')).join('');
}
function railDecrypt(text, rails) {
  const n = Math.max(2, Math.min(10, parseInt(rails) || 3));
  if (n === 1) return text;
  const pattern = [];
  let r = 0, dir = 1;
  for (let i = 0; i < text.length; i++) {
    pattern.push(r);
    if (r === 0) dir = 1;
    else if (r === n - 1) dir = -1;
    r += dir;
  }
  const counts = Array(n).fill(0);
  pattern.forEach(row => counts[row]++);
  const chunks = [];
  let idx = 0;
  for (let i = 0; i < n; i++) {
    chunks.push(text.slice(idx, idx + counts[i]).split(''));
    idx += counts[i];
  }
  const pointers = Array(n).fill(0);
  return pattern.map(row => chunks[row][pointers[row]++]).join('');
}

// --- Columnar Transposition ---
function getColumnOrder(key) {
  const k = key.toUpperCase().replace(/[^A-Z]/g, '') || 'KEY';
  const cols = k.split('').map((ch, i) => ({ ch, i }));
  cols.sort((a, b) => a.ch.localeCompare(b.ch) || a.i - b.i);
  return cols.map(c => c.i);
}
function columnarEncrypt(text, key) {
  const k = key.toUpperCase().replace(/[^A-Z]/g, '') || 'KEY';
  const numCols = k.length;
  const rows = Math.ceil(text.length / numCols);
  const table = Array.from({ length: rows }, () => Array(numCols).fill(''));
  for (let i = 0; i < text.length; i++) {
    table[Math.floor(i / numCols)][i % numCols] = text[i];
  }
  const order = getColumnOrder(k);
  let out = '';
  for (const col of order) {
    for (let row = 0; row < rows; row++) {
      if (table[row][col]) out += table[row][col];
    }
  }
  return out;
}
function columnarDecrypt(text, key) {
  const k = key.toUpperCase().replace(/[^A-Z]/g, '') || 'KEY';
  const numCols = k.length;
  const rows = Math.ceil(text.length / numCols);
  const order = getColumnOrder(k);
  const colLens = Array(numCols).fill(rows);
  const rem = text.length % numCols;
  if (rem !== 0) {
    for (let c = rem; c < numCols; c++) colLens[c] = rows - 1;
  }
  const cols = Array.from({ length: numCols }, () => []);
  let idx = 0;
  for (const col of order) {
    const len = colLens[col];
    cols[col] = text.slice(idx, idx + len).split('');
    idx += len;
  }
  let out = '';
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < numCols; c++) {
      if (cols[c][r] !== undefined) out += cols[c][r];
    }
  }
  return out;
}

// --- XOR Cipher ---
function xorEncrypt(text, key) {
  const k = key || 'KEY';
  let out = [];
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i) ^ k.charCodeAt(i % k.length);
    out.push(c.toString(16).padStart(2, '0').toUpperCase());
  }
  return out.join(' ');
}
function xorDecrypt(hexText, key) {
  const k = key || 'KEY';
  const bytes = hexText.trim().split(/\s+/).filter(Boolean);
  let out = '';
  bytes.forEach((b, i) => {
    const val = parseInt(b, 16);
    if (!isNaN(val)) out += String.fromCharCode(val ^ k.charCodeAt(i % k.length));
  });
  return out;
}

// --- Vernam Cipher (One-Time Pad) ---
function vernamEncrypt(text, key) {
  if (!key) return '';
  let out = [];
  for (let i = 0; i < text.length; i++) {
    const kc = key.charCodeAt(i % key.length);
    const pc = text.charCodeAt(i);
    out.push((pc ^ kc).toString(2).padStart(8, '0'));
  }
  return out.join(' ');
}
function vernamDecrypt(binText, key) {
  const parts = binText.trim().split(/\s+/).filter(Boolean);
  let out = '';
  parts.forEach((bits, i) => {
    const val = parseInt(bits, 2);
    if (!isNaN(val)) out += String.fromCharCode(val ^ key.charCodeAt(i % key.length));
  });
  return out;
}

// --- Hill Cipher (Supports 2x2 AND 3x3) ---
function parseHillKey(keyStr) {
  const nums = keyStr.split(/[\s,]+/).map(Number).filter(n => !isNaN(n));
  const mod = n => ((n % 26) + 26) % 26;

  if (nums.length >= 9) {
    // 3x3 matrix
    return { n: 3, values: nums.slice(0, 9).map(mod) };
  }
  if (nums.length >= 4) {
    // 2x2 matrix
    return { n: 2, values: nums.slice(0, 4).map(mod) };
  }
  // fallback 2x2
  return { n: 2, values: [3, 3, 2, 5] };
}

function modInv(a, m = 26) {
  a = ((a % m) + m) % m;
  for (let x = 1; x < m; x++) if ((a * x) % m === 1) return x;
  return -1;
}

function hillDetMod26(values) {
  const mod = x => ((x % 26) + 26) % 26;
  if (values.length === 4) {
    const [a, b, c, d] = values;
    return mod(a * d - b * c);
  }
  const [a, b, c, d, e, f, g, h, i] = values;
  const det =
    a * (e * i - f * h) -
    b * (d * i - f * g) +
    c * (d * h - e * g);
  return mod(det);
}

function hillInverseMatrix(values) {
  const mod = x => ((x % 26) + 26) % 26;
  const det = hillDetMod26(values);
  const invDet = modInv(det, 26);
  if (invDet === -1) return null;

  if (values.length === 4) {
    const [a, b, c, d] = values;
    return [
      mod(d * invDet),
      mod(-b * invDet),
      mod(-c * invDet),
      mod(a * invDet)
    ];
  }

  // 3x3 cofactor + adjugate + det^-1
  const [a, b, c, d, e, f, g, h, i] = values;
  const cof = [
    mod((e * i - f * h)),
    mod(-(d * i - f * g)),
    mod((d * h - e * g)),
    mod(-(b * i - c * h)),
    mod((a * i - c * g)),
    mod(-(a * h - b * g)),
    mod((b * f - c * e)),
    mod(-(a * f - c * d)),
    mod((a * e - b * d))
  ];
  // Adjugate is transpose of cofactor
  const adj = [
    cof[0], cof[3], cof[6],
    cof[1], cof[4], cof[7],
    cof[2], cof[5], cof[8]
  ];
  return adj.map(v => mod(v * invDet));
}

function hillMultiplyBlock(vec, matrix, n) {
  const mod = x => ((x % 26) + 26) % 26;
  const out = [];
  for (let r = 0; r < n; r++) {
    let sum = 0;
    for (let c = 0; c < n; c++) {
      sum += matrix[r * n + c] * vec[c];
    }
    out.push(mod(sum));
  }
  return out;
}

function hillProcess(text, keyStr, isDecrypt) {
  const { n, values } = parseHillKey(keyStr);
  const clean = text.toUpperCase().replace(/[^A-Z]/g, '');
  const padded = clean.length % n === 0 ? clean : clean + 'X'.repeat(n - (clean.length % n));

  const matrix = isDecrypt ? hillInverseMatrix(values) : values;
  if (!matrix) {
    lastPairs = [];
    return 'ERROR: Matrix determinant is not invertible mod 26 (gcd(det, 26) must be 1)';
  }

  let out = '';
  lastPairs = [];
  for (let i = 0; i < padded.length; i += n) {
    const blockStr = padded.slice(i, i + n);
    const vec = blockStr.split('').map(ch => ch.charCodeAt(0) - 65);
    const resVec = hillMultiplyBlock(vec, matrix, n);
    const resStr = resVec.map(v => String.fromCharCode(v + 65)).join('');
    out += resStr;
    lastPairs.push({ in: blockStr, out: resStr });
  }
  return out;
}

function hillEncrypt(text, keyStr) { return hillProcess(text, keyStr, false); }
function hillDecrypt(text, keyStr) { return hillProcess(text, keyStr, true); }

// --- Playfair Cipher (5x5) ---
function buildPlayfairGrid(keyword) {
  const cleaned = keyword.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  const seen = new Set();
  const chars = [];
  for (const ch of cleaned) if (!seen.has(ch)) { seen.add(ch); chars.push(ch); }
  for (const ch of PLAYFAIR_ALPHABET) if (!seen.has(ch)) { seen.add(ch); chars.push(ch); }
  const grid = [];
  for (let r = 0; r < 5; r++) grid.push(chars.slice(r * 5, r * 5 + 5));
  return grid;
}
function findPosInGrid(grid, ch) {
  for (let r = 0; r < 5; r++)
    for (let c = 0; c < 5; c++)
      if (grid[r][c] === ch) return { r, c };
  return null;
}
function preprocessPlayfair(text) {
  const s = text.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  const pairs = [];
  let i = 0;
  while (i < s.length) {
    const a = s[i];
    if (i + 1 >= s.length) { pairs.push(a + (a === 'X' ? 'Q' : 'X')); i += 1; }
    else {
      const b = s[i + 1];
      if (a === b) { pairs.push(a + (a === 'X' ? 'Q' : 'X')); i += 1; }
      else { pairs.push(a + b); i += 2; }
    }
  }
  return pairs;
}
function playfairEncryptPair(pair, grid) {
  const p1 = findPosInGrid(grid, pair[0]);
  const p2 = findPosInGrid(grid, pair[1]);
  if (p1.r === p2.r) return grid[p1.r][(p1.c + 1) % 5] + grid[p2.r][(p2.c + 1) % 5];
  if (p1.c === p2.c) return grid[(p1.r + 1) % 5][p1.c] + grid[(p2.r + 1) % 5][p2.c];
  return grid[p1.r][p2.c] + grid[p2.r][p1.c];
}
function playfairDecryptPair(pair, grid) {
  const p1 = findPosInGrid(grid, pair[0]);
  const p2 = findPosInGrid(grid, pair[1]);
  if (p1.r === p2.r) return grid[p1.r][(p1.c + 4) % 5] + grid[p2.r][(p2.c + 4) % 5];
  if (p1.c === p2.c) return grid[(p1.r + 4) % 5][p1.c] + grid[(p2.r + 4) % 5][p2.c];
  return grid[p1.r][p2.c] + grid[p2.r][p1.c];
}
function cleanupPlayfair(text) {
  let s = text;
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 1; i < s.length - 1; i++) {
      if (s[i] === 'X' && s[i - 1] === s[i + 1]) {
        s = s.slice(0, i) + s.slice(i + 1);
        changed = true; break;
      }
    }
  }
  if (s.endsWith('X')) s = s.slice(0, -1);
  return s;
}
function playfairEncrypt(text, key) {
  const grid = buildPlayfairGrid(key);
  const pairs = preprocessPlayfair(text);
  lastPairs = [];
  return pairs.map(p => {
    const res = playfairEncryptPair(p, grid);
    lastPairs.push({ in: p, out: res });
    return res;
  }).join('');
}
function playfairDecrypt(text, key) {
  const grid = buildPlayfairGrid(key);
  const s = text.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  lastPairs = [];
  let out = '';
  for (let i = 0; i < s.length; i += 2) {
    const pair = s[i] + (s[i + 1] || 'X');
    const res = playfairDecryptPair(pair, grid);
    out += res;
    lastPairs.push({ in: pair, out: res });
  }
  return cleanupPlayfair(out);
}

/* ============================================================
   2. CIPHER CONFIG
   ============================================================ */
const CIPHER_CONFIG = {
  shift: {
    name: 'Shift Cipher',
    defaultKey: '5',
    keyLabel: 'Shift Amount (1–25)',
    keyHint: 'Each letter is shifted forward/backward by this number mod 26.',
    defaultInput: 'HELLO WORLD',
    encrypt: (t, k) => shiftEncrypt(t, parseInt(k) || 0),
    decrypt: (t, k) => shiftDecrypt(t, parseInt(k) || 0),
    viz: 'shift'
  },
  rot13: {
    name: 'ROT13',
    defaultKey: '13',
    keyLabel: 'Fixed Shift (13)',
    keyHint: 'ROT13 is a fixed shift of 13. Encryption and decryption are identical.',
    defaultInput: 'HELLO WORLD',
    encrypt: (t) => shiftEncrypt(t, 13),
    decrypt: (t) => shiftEncrypt(t, 13),
    disableKey: true,
    viz: 'shift'
  },
  caesar: {
    name: 'Caesar Cipher',
    defaultKey: '3',
    keyLabel: 'Classic Shift (3)',
    keyHint: 'Julius Caesar\'s cipher shifts every letter by 3 positions.',
    defaultInput: 'ATTACK AT DAWN',
    encrypt: (t, k) => shiftEncrypt(t, parseInt(k) || 3),
    decrypt: (t, k) => shiftDecrypt(t, parseInt(k) || 3),
    viz: 'shift'
  },
  vigenere: {
    name: 'Vigenère Cipher',
    defaultKey: 'LEMON',
    keyLabel: 'Keyword',
    keyHint: 'Alphabetic keyword repeated across the message; shifts vary per letter.',
    defaultInput: 'ATTACKATDAWN',
    encrypt: (t, k) => vigTransform(t, k, 'enc'),
    decrypt: (t, k) => vigTransform(t, k, 'dec'),
    viz: 'vigenere'
  },
  railfence: {
    name: 'Rail Fence Cipher',
    defaultKey: '3',
    keyLabel: 'Number of Rails (2–10)',
    keyHint: 'Plaintext is written in a zig-zag pattern across rails, then read row by row.',
    defaultInput: 'WEAREDISCOVEREDFLEEATONCE',
    encrypt: (t, k) => railEncrypt(t, k),
    decrypt: (t, k) => railDecrypt(t, k),
    viz: 'railfence'
  },
  columnar: {
    name: 'Columnar Transposition',
    defaultKey: 'ZEBRAS',
    keyLabel: 'Keyword',
    keyHint: 'Columns are labelled with keyword letters; ciphertext is read by alphabetical column order.',
    defaultInput: 'WEAREDISCOVEREDFLEEATONCE',
    encrypt: (t, k) => columnarEncrypt(t, k),
    decrypt: (t, k) => columnarDecrypt(t, k),
    viz: 'columnar'
  },
  xor: {
    name: 'XOR Cipher',
    defaultKey: 'SECRET',
    keyLabel: 'Key String',
    keyHint: 'Each character is XORed with the repeating key and output as 2-digit hex bytes.',
    defaultInput: 'Hello XOR',
    encrypt: (t, k) => xorEncrypt(t, k),
    decrypt: (t, k) => xorDecrypt(t, k),
    viz: 'xor'
  },
  vernam: {
    name: 'Vernam Cipher (OTP)',
    defaultKey: 'MYSECRETKEY12345',
    keyLabel: 'One-Time Pad Key (same length as text)',
    keyHint: 'True Vernam/OTP XORs each byte with a unique key byte and outputs 8-bit binary.',
    defaultInput: 'HELLO',
    encrypt: (t, k) => vernamEncrypt(t, k),
    decrypt: (t, k) => vernamDecrypt(t, k),
    randomKey: true,
    viz: 'vernam'
  },
  hill: {
    name: 'Hill Cipher (2×2 & 3×3)',
    defaultKey: '6, 24, 1, 13, 16, 10, 20, 17, 15',
    keyLabel: 'Matrix Numbers (4 numbers = 2×2, 9 numbers = 3×3)',
    keyHint: '3×3 default above (det=25, invertible mod 26). Enter 4 numbers like 3, 3, 2, 5 for 2×2.',
    defaultInput: 'ACT',
    encrypt: (t, k) => hillEncrypt(t, k),
    decrypt: (t, k) => hillDecrypt(t, k),
    viz: 'hill'
  },
  playfair: {
    name: 'Playfair Cipher (5×5)',
    defaultKey: 'MONARCHY',
    keyLabel: 'Keyword',
    keyHint: 'Duplicates removed · J merged with I · Matrix updates live.',
    defaultInput: 'INSTRUMENTS',
    encrypt: (t, k) => playfairEncrypt(t, k),
    decrypt: (t, k) => playfairDecrypt(t, k),
    viz: 'playfair'
  },
  runningkey: {
    name: 'Book / Running Key Cipher',
    defaultKey: 'THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG',
    keyLabel: 'Key Text (Book Excerpt / Running Key)',
    keyHint: 'A long passage of text (longer than the message) is used as the running key stream.',
    defaultInput: 'MEET ME AT MIDNIGHT',
    encrypt: (t, k) => vigTransform(t, k, 'enc'),
    decrypt: (t, k) => vigTransform(t, k, 'dec'),
    viz: 'runningkey'
  }
};

/* ============================================================
   3. DOCUMENTATION DATA
   ============================================================ */
const DOCS = {
  shift: {
    how: [
      { title: 'Choose a shift value k (1–25)', text: 'The shared secret is an integer k representing how many positions each letter moves forward in the 26-letter alphabet.' },
      { title: 'Encryption formula', text: 'For each plaintext letter with value P (A=0..Z=25), compute C = (P + k) mod 26. Non-alphabetic characters remain unchanged.' },
      { title: 'Decryption formula', text: 'Compute P = (C - k + 26) mod 26 to reverse the shift.' }
    ],
    example: 'With k = 5: HELLO → MJQQT.',
    limitations: [
      { title: 'Tiny keyspace', text: 'Only 25 possible keys — trivially breakable by trying every shift.' },
      { title: 'Single-letter frequency leaks', text: 'Letter patterns and frequencies (E, T, A, O) are preserved exactly.' },
      { title: 'No diffusion', text: 'Changing one plaintext letter changes only one ciphertext letter.' }
    ],
    attacks: [
      { tag: 'Exhaustive', title: 'Brute Force', text: 'Try all 25 shifts and visually inspect which produces readable English.', note: 'Takes less than a millisecond by hand or computer.' },
      { tag: 'Statistical', title: 'Frequency Analysis', text: 'Map the most frequent ciphertext letter to E, second to T, etc.' },
      { tag: 'Known-Plaintext', title: 'Single Pair', text: 'One known plaintext-ciphertext letter immediately reveals k = (C - P) mod 26.' }
    ],
    defense: [
      { title: 'Never use alone', text: 'Replace with AES or ChaCha20 for real security.' },
      { title: 'Combine with transposition', text: 'Historical layering with columnar transposition still fails against modern computers.' },
      { title: 'Rotate keys', text: 'Changing shifts per character leads to Vigenère or OTP.' }
    ],
    apps: [
      { title: 'Puzzles & education', text: 'Used to introduce modular arithmetic and brute-force concepts.' },
      { title: 'CAPTCHA / simple obfuscation', text: 'Occasionally used to slightly obscure hints in games, never for security.' },
      { title: 'ROT13 on forums', text: 'Hides spoilers or punchlines from casual reading.' }
    ]
  },
  rot13: {
    how: [
      { title: 'Fixed shift of 13', text: 'ROT13 is a special case of the Caesar cipher where k = 13.' },
      { title: 'Self-inverse property', text: 'Because 13 + 13 = 26 ≡ 0 (mod 26), applying ROT13 twice returns the original text. Encrypt and decrypt are identical.' },
      { title: 'Alphabetic only', text: 'Only A–Z / a–z are rotated by 13; digits and punctuation stay unchanged.' }
    ],
    example: 'HELLO → URYYB → HELLO.',
    limitations: [
      { title: 'No key at all', text: 'There is no secret — anyone who recognizes ROT13 decodes it instantly.' },
      { title: 'Not encryption', text: 'Provides zero confidentiality; designed only against accidental reading.' }
    ],
    attacks: [
      { tag: 'Trivial', title: 'Direct ROT13', text: 'Apply ROT13 again to recover plaintext with no computation.' },
      { tag: 'Statistical', title: 'Frequency Analysis', text: 'Exact same weakness as Caesar cipher.' }
    ],
    defense: [
      { title: 'Use real encryption', text: 'Treat ROT13 as an encoding/obfuscation format, never as security.' }
    ],
    apps: [
      { title: 'Usenet & forums', text: 'Classic way to hide spoilers, puzzle solutions, or offensive jokes.' },
      { title: 'Software obfuscation', text: 'Hides plain strings in binaries from casual `strings` inspection.' }
    ]
  },
  caesar: {
    how: [
      { title: 'Shift by 3', text: 'Historically used by Julius Caesar with a fixed shift of 3: A→D, B→E, ..., Z→C.' },
      { title: 'Encrypt & decrypt', text: 'Encrypt: C = (P + 3) mod 26. Decrypt: P = (C - 3 + 26) mod 26.' },
      { title: 'Case preservation', text: 'Uppercase stays uppercase and lowercase stays lowercase.' }
    ],
    example: 'ATTACK AT DAWN → DWWDFN DW GDZQ.',
    limitations: [
      { title: 'Fixed or narrow key', text: 'When hardcoded to 3, there is only 1 key; even generalized, only 25.' },
      { title: 'Preserves language statistics', text: 'Word lengths and letter frequencies match plaintext.' },
      { title: 'No modern security', text: 'Completely broken by trivial inspection.' }
    ],
    attacks: [
      { tag: 'Brute Force', title: '25-Shift Search', text: 'Check all 25 shifts for English words.' },
      { tag: 'Statistical', title: 'Frequency Analysis', text: 'Most common letter in ciphertext is almost certainly E shifted by 3.' }
    ],
    defense: [
      { title: 'Use polyalphabetic or modern ciphers', text: 'Vigenère, Playfair, or AES remove fixed single-letter shifts.' },
      { title: 'Random per-message shift', text: 'Still only 25 keys — insufficient.' }
    ],
    apps: [
      { title: 'History & teaching', text: 'First substitution cipher taught in every cryptography course.' },
      { title: 'Puzzle hunts', text: 'Common in CTF beginner challenges.' }
    ]
  },
  vigenere: {
    how: [
      { title: 'Key repetition', text: 'Choose an alphabetic keyword (e.g., LEMON) and repeat it beneath the plaintext.' },
      { title: 'Polyalphabetic shift', text: 'Each plaintext letter is shifted by the corresponding key letter value (A=0..Z=25).' },
      { title: 'Formula', text: 'Encrypt: C_i = (P_i + K_i) mod 26. Decrypt: P_i = (C_i - K_i + 26) mod 26.' }
    ],
    example: 'Plaintext ATTACKATDAWN + Key LEMONLEMONLE → LXFOPVEFRNHR.',
    limitations: [
      { title: 'Repeating key period', text: 'Repeating the same keyword creates periodic patterns in the ciphertext.' },
      { title: 'Key length leakage', text: 'Kasiski examination or Friedman test finds the key length.' },
      { title: 'Not secure against modern computing', text: 'Breaks quickly once key length is small.' }
    ],
    attacks: [
      { tag: 'Kasiski / IC', title: 'Find Key Length', text: 'Repeated digraphs/trigraphs reveal the period via greatest common divisors; Index of Coincidence confirms.' },
      { tag: 'Frequency', title: 'Per-Column Frequency Analysis', text: 'Once period L is known, split ciphertext into L Caesar sub-ciphers and solve each.' },
      { tag: 'Automated', title: 'Dictionary / Hill Climbing', text: 'Automated solvers recover medium-length keys in seconds.' }
    ],
    defense: [
      { title: 'Non-repeating key', text: 'Use a key as long as the message (Running Key or One-Time Pad).' },
      { title: 'High-entropy key', text: 'Avoid dictionary words as keywords.' },
      { title: 'Modern AEAD ciphers', text: 'Use AES-GCM or ChaCha20-Poly1305.' }
    ],
    apps: [
      { title: '19th-century diplomacy', text: 'Called "le chiffre indéchiffrable" for centuries.' },
      { title: 'Autokey & Rotor inspiration', text: 'Direct predecessor to polyalphabetic stream machines.' },
      { title: 'CTF crypto challenges', text: 'Classic medium-difficulty challenge.' }
    ]
  },
  railfence: {
    how: [
      { title: 'Choose number of rails r', text: 'Write the plaintext in a zig-zag down and up across r horizontal rails.' },
      { title: 'Read row by row', text: 'Ciphertext is obtained by reading all letters from rail 0 left-to-right, then rail 1, ..., rail r-1.' },
      { title: 'Decryption', text: 'Compute the zig-zag row pattern, split ciphertext lengths per rail, and read zig-zag back.' }
    ],
    example: 'WEAREDISCOVEREDFLEEATONCE with 3 rails → WECRLTEERDSOEEFEAOCAIVDEN.',
    limitations: [
      { title: 'No substitution', text: 'Letter frequencies are completely unchanged.' },
      { title: 'Small rail count', text: 'Rails are usually between 2 and 10.' },
      { title: 'Pattern leaks', text: 'Anagramming and digraph scores break it easily.' }
    ],
    attacks: [
      { tag: 'Brute Force', title: 'Try 2..N Rails', text: 'Try each rail count and score output for English n-grams.' },
      { tag: 'Anagramming', title: 'Simulated Annealing', text: 'Since letters are preserved, transposition solvers reorder them easily.' }
    ],
    defense: [
      { title: 'Double transposition', text: 'Apply Rail Fence twice or combine with substitution.' },
      { title: 'Use modern permutation networks', text: 'Designed with strict avalanche criteria.' }
    ],
    apps: [
      { title: 'WWI trench ciphers', text: 'Used as a quick field transposition cipher.' },
      { title: 'Puzzle & CTF competitions', text: 'Popular for introducing transposition.' }
    ]
  },
  columnar: {
    how: [
      { title: 'Keyword & column numbering', text: 'Write plaintext in rows under a keyword. Number columns according to alphabetical order of keyword letters.' },
      { title: 'Read columns in order', text: 'Ciphertext is formed by reading down column 1, then column 2, etc., according to alphabetical column order.' },
      { title: 'Decryption', text: 'Determine column lengths from message length and keyword, fill columns in sorted order, then read rows.' }
    ],
    example: 'Keyword ZEBRAS on WEAREDISCOVEREDFLEEATONCE → EVLNACDTESEAROFODEECWIREE.',
    limitations: [
      { title: 'Preserves letter frequencies', text: 'Same letters, only reordered.' },
      { title: 'Keyword length limits block', text: 'Small keyword means small column count.' },
      { title: 'Weak against anagramming', text: 'Digraph statistics still reveal English letters.' }
    ],
    attacks: [
      { tag: 'Brute Force', title: 'Keyword / Width Search', text: 'Try column widths and score resulting plaintext.' },
      { tag: 'Anagramming', title: 'Digraph Scoring', text: 'Simulated annealing over column permutations.' }
    ],
    defense: [
      { title: 'Double columnar transposition', text: 'Significantly harder for manual cryptanalysis.' },
      { title: 'Combine with substitution', text: 'Eliminates simple frequency retention.' }
    ],
    apps: [
      { title: 'Military field ciphers', text: 'Used in WWI and WWII when substitution was too slow.' },
      { title: 'Teaching diffusion', text: 'Demonstrates how transposition mixes positions.' }
    ]
  },
  xor: {
    how: [
      { title: 'Bitwise exclusive-OR', text: 'Each plaintext character byte is XORed (⊕) with a character from the repeating key.' },
      { title: 'Hex output', text: 'Because XOR produces arbitrary bytes, the result is displayed as 2-digit hexadecimal bytes.' },
      { title: 'Self-inverse', text: '(P ⊕ K) ⊕ K = P — the exact same operation decrypts.' }
    ],
    example: 'ASCII("A") = 0x41, Key "K" = 0x4B → 0x41 ⊕ 0x4B = 0x0A.',
    limitations: [
      { title: 'Repeating key vulnerability', text: 'If key is shorter than plaintext, XORing two ciphertexts cancels the key.' },
      { title: 'Known-plaintext reveals key', text: 'C ⊕ P = K immediately reveals the keystream.' },
      { title: 'No integrity', text: 'No authentication or tamper detection.' }
    ],
    attacks: [
      { tag: 'Two-Time Pad', title: 'Ciphertext XOR', text: 'C1 ⊕ C2 = P1 ⊕ P2, allowing statistical crib-dragging.' },
      { tag: 'Known-Plaintext', title: 'Recover Keystream', text: 'One known phrase reveals the entire repeating key.' }
    ],
    defense: [
      { title: 'Never reuse key stream', text: 'Use a true One-Time Pad or CSPRNG stream cipher.' },
      { title: 'Authenticate', text: 'Add HMAC or use AEAD like AES-GCM / ChaCha20-Poly1305.' }
    ],
    apps: [
      { title: 'Stream ciphers & OTP', text: 'Core operation inside ChaCha20, RC4, and hardware OTPs.' },
      { title: 'Simple file obfuscation', text: 'Basic XOR masking in malware or game assets.' }
    ]
  },
  vernam: {
    how: [
      { title: 'True One-Time Pad', text: 'Gilbert Vernam (1917) combined plaintext with a key stream using XOR.' },
      { title: 'Three rules for perfect secrecy', text: '1) Key must be truly random. 2) Key must be at least as long as plaintext. 3) Key must never be reused.' },
      { title: 'Binary output', text: 'Each byte is XORed with its corresponding key byte and shown as 8-bit binary.' }
    ],
    example: 'HELLO ⊕ MYSEC... → 8-bit binary blocks.',
    limitations: [
      { title: 'Key distribution problem', text: 'Sending a key as long as the message is as hard as sending the message.' },
      { title: 'Key reuse destroys secrecy', text: 'Reusing an OTP turns it into a two-time pad.' },
      { title: 'Impractical for bulk data', text: 'Requires massive pre-shared random key material.' }
    ],
    attacks: [
      { tag: 'Key Reuse', title: 'Two-Time Pad Attack', text: 'If two messages use the same pad, XORing ciphertexts reveals plaintext XOR.' },
      { tag: 'Implementation', title: 'Side-Channel / RNG Weakness', text: 'If the pad is pseudo-random rather than truly random, predictability breaks it.' }
    ],
    defense: [
      { title: 'CSPRNG + stream cipher', text: 'Use AES-CTR or ChaCha20 with unique nonces instead of manual OTP.' },
      { title: 'Quantum key distribution', text: 'QKD enables provably secure key distribution for OTP.' }
    ],
    apps: [
      { title: 'Washington–Moscow hotline', text: 'Historically used OTP tapes for highest-level diplomatic traffic.' },
      { title: 'Information-theoretic security', text: 'Only cipher proven unbreakable even with infinite compute.' }
    ]
  },
  hill: {
    how: [
      { title: 'Works on n × n matrices (2×2, 3×3, etc.)', text: '2×2 encrypts digraphs (2 letters); 3×3 encrypts trigraphs (3 letters). Any n×n matrix can be used as long as its determinant is coprime to 26.' },
      { title: 'Convert letters to numbers (A=0..Z=25)', text: 'Split plaintext into blocks of size n (pad with X if needed) and treat each block as a column vector.' },
      { title: 'Encrypt by matrix multiplication mod 26', text: 'C = (K · P) mod 26. For 3×3, each output letter is the dot product of a matrix row with the 3-letter block.' },
      { title: 'Decrypt using K⁻¹ mod 26', text: 'Compute the inverse matrix modulo 26 using cofactors, adjugate, and det⁻¹ mod 26, then P = (K⁻¹ · C) mod 26.' }
    ],
    example: '3×3 key [6,24,1; 13,16,10; 20,17,15] on ACT → POH. 2×2 key [3,3; 2,5] on HELP → HIAT.',
    limitations: [
      { title: 'Known-plaintext vulnerable', text: 'n known plaintext blocks give C = PK, so K = C·P⁻¹ mod 26 — the matrix is recovered directly.' },
      { title: 'Padding needed', text: 'Block cipher requires padding the last block to a multiple of n.' },
      { title: 'Not all matrices invertible', text: 'Determinant must not share a factor with 26 (must be odd and not divisible by 13).' }
    ],
    attacks: [
      { tag: 'Known-Plaintext', title: 'Linear Algebra Attack', text: 'Collect n linearly independent plaintext blocks and their ciphertexts → solve K = C · P⁻¹ mod 26.' },
      { tag: 'Chosen-Plaintext', title: 'Recover Matrix', text: 'Encrypting basis vectors [1,0,...] and [0,1,...] directly reveals every column of the matrix.' },
      { tag: 'Statistical', title: 'Frequency / Digraph Leaks', text: 'For small matrices (2×2), letter frequencies still correlate with plaintext.' }
    ],
    defense: [
      { title: 'Larger matrices (3×3 or larger)', text: 'Hides trigraph frequencies much better than 2×2.' },
      { title: 'Random padding', text: 'Prevents alignment and known-block attacks.' },
      { title: 'Use modern block ciphers', text: 'AES operates on 128-bit blocks with S-boxes, multiple rounds, and key expansion.' }
    ],
    apps: [
      { title: 'First linear block cipher', text: 'Lester Hill (1929) demonstrated algebraic block encryption using 2×2, 3×3, and larger matrices.' },
      { title: 'Cryptography courses', text: 'Standard introduction to linear algebra and modular inverses in cryptography.' },
      { title: 'CTF challenges', text: 'Common in reverse engineering and crypto puzzles.' }
    ]
  },
  playfair: {
    how: [
      { title: 'Key Schedule — build the 5×5 grid', text: 'Take the keyword, remove duplicate letters, merge J→I, write unique letters first, then fill remaining alphabet.' },
      { title: 'Preprocess into digraphs', text: 'Split into pairs; insert X between identical pair letters (e.g. LL→LX) and pad odd length with X.' },
      { title: 'Apply the three encryption rules', text: 'Same row → shift right. Same column → shift down. Rectangle → swap columns.' },
      { title: 'Decryption', text: 'Reverse direction: left for same row, up for same column, same swap for rectangle; strip filler X.' }
    ],
    example: 'MONARCHY + INSTRUMENTS → GATLMZCLRQXA.',
    limitations: [
      { title: 'Letters only', text: '5×5 grid only holds A–Z; no digits or punctuation.' },
      { title: 'I/J ambiguity', text: 'I and J share a cell.' },
      { title: 'Weak diffusion', text: 'Change affects only 2 output letters.' },
      { title: 'Digraph frequency leaks', text: '676 digraphs still analyzable.' }
    ],
    attacks: [
      { tag: 'Statistical', title: 'Digraph Frequency Analysis', text: 'Common digraphs TH, HE, IN map consistently to same ciphertext pairs.' },
      { tag: 'Known-Plaintext', title: 'Grid Structural Leakage', text: 'If AB→CD then BA→DC; reveals row/column relationships.' },
      { tag: 'Brute Force', title: 'Keyword Search', text: 'Short dictionary keywords tried rapidly with scoring.' }
    ],
    defense: [
      { title: 'Long random keywords', text: 'Avoids predictable grid.' },
      { title: 'Key rotation', text: 'New grid per message.' },
      { title: '6×6 grid or modern cipher', text: 'Handles alphanumerics, or replace with AES.' }
    ],
    apps: [
      { title: 'WWI & WWII military', text: 'Used by British and Allied tactical forces.' },
      { title: 'Cryptography education', text: 'Most-taught digraph cipher.' },
      { title: 'CTF challenges', text: 'Classic digraph puzzle.' }
    ]
  },
  runningkey: {
    how: [
      { title: 'Use a book / long text as key', text: 'A passage of text (same length or longer than plaintext) is chosen as the running keystream.' },
      { title: 'Add letter values mod 26', text: 'Each plaintext letter is shifted by the corresponding letter of the key text (A=0..Z=25), non-letters skipped in key.' },
      { title: 'Decrypt by subtraction', text: 'Subtract key text letter values mod 26.' }
    ],
    example: 'Plaintext MEET + Key text THEQ... → FIV... (mod 26 additive).',
    limitations: [
      { title: 'Natural-language key leaks', text: 'Because key text is English, ciphertext has biased digraph distributions.' },
      { title: 'Book selection must be secret', text: 'If attacker knows the book, it is instantly broken.' },
      { title: 'Not truly random', text: 'Fails OTP requirements for perfect secrecy.' }
    ],
    attacks: [
      { tag: 'Statistical', title: 'Probabilistic Word Search', text: 'Because P and K are both English, C_i = P_i + K_i mod 26 has predictable peaks.' },
      { tag: 'Known-Plaintext', title: 'Recover Key Excerpt', text: 'C - P mod 26 reveals the key text, which can be searched in books.' }
    ],
    defense: [
      { title: 'True random OTP', text: 'Replace natural-language key with truly random bytes.' },
      { title: 'Modern stream cipher', text: 'Use ChaCha20 with random nonce.' }
    ],
    apps: [
      { title: 'Cold War espionage', text: 'Running key from agreed books/quotes used in spy tradecraft.' },
      { title: 'Puzzle literature', text: 'Classic cipher in detective fiction and cryptograms.' }
    ]
  }
};

/* ============================================================
   4. UI STATE & HELPERS
   ============================================================ */
function updateCharCount() {
  const n = document.getElementById('input').value.length;
  document.getElementById('input-count').textContent = `${n} char${n === 1 ? '' : 's'}`;
}

function setMode(mode) {
  currentMode = mode;
  const toggle = document.getElementById('mode-toggle');
  document.querySelectorAll('.mode-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.mode === mode)
  );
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
}

function loadCipher(cipherKey) {
  currentCipher = cipherKey;
  const cfg = CIPHER_CONFIG[cipherKey];

  const keyInput = document.getElementById('key-input');
  const keyLabel = document.getElementById('key-label');
  const keyHint = document.getElementById('key-hint');
  const randomBtn = document.getElementById('random-key-btn');

  keyLabel.textContent = cfg.keyLabel;
  keyHint.textContent = cfg.keyHint;
  keyInput.value = cfg.defaultKey;
  keyInput.disabled = !!cfg.disableKey;
  keyInput.style.opacity = cfg.disableKey ? '0.6' : '1';
  randomBtn.style.display = cfg.randomKey ? 'inline-block' : 'none';

  document.getElementById('input').value = cfg.defaultInput;
  document.getElementById('output').value = '';

  renderDocs(cipherKey);
  setMode('encrypt');
  updateCharCount();
  processText();
}

function processText() {
  const cfg = CIPHER_CONFIG[currentCipher];
  const key = document.getElementById('key-input').value;
  const input = document.getElementById('input').value;
  const output = document.getElementById('output');
  lastPairs = [];

  let result = '';
  if (currentMode === 'encrypt') {
    result = cfg.encrypt(input, key);
  } else {
    result = cfg.decrypt(input, key);
  }
  output.value = result;

  renderVisualization(result);
}

/* ============================================================
   5. VISUALIZATION ENGINE
   ============================================================ */
function renderVisualization(resultText) {
  const container = document.getElementById('viz-container');
  const titleEl = document.getElementById('viz-title');
  const metaEl = document.getElementById('viz-meta');
  const cfg = CIPHER_CONFIG[currentCipher];
  const key = document.getElementById('key-input').value;
  const input = document.getElementById('input').value;

  container.innerHTML = '';

  // 1. Playfair 5x5
  if (cfg.viz === 'playfair') {
    titleEl.textContent = 'Key Grid (5 × 5)';
    metaEl.textContent = '5 × 5';
    const grid = buildPlayfairGrid(key);

    const wrapper = document.createElement('div');
    wrapper.className = 'grid-wrapper';
    const gridEl = document.createElement('div');
    gridEl.className = 'grid';
    gridEl.id = 'grid';

    for (let r = 0; r < 5; r++) {
      for (let c = 0; c < 5; c++) {
        const cell = document.createElement('div');
        cell.className = 'grid-cell';
        const ch = grid[r][c];
        if (ch === 'I') { cell.classList.add('ij'); cell.textContent = 'I/J'; }
        else cell.textContent = ch;
        gridEl.appendChild(cell);
      }
    }
    wrapper.appendChild(gridEl);
    container.appendChild(wrapper);

    const legend = document.createElement('div');
    legend.className = 'legend';
    legend.innerHTML = `<span><i class="lg-in"></i>Input letters</span><span><i class="lg-out"></i>Output letters</span>`;
    container.appendChild(legend);

    const strip = document.createElement('div');
    strip.className = 'pair-strip';
    strip.id = 'pair-strip';
    container.appendChild(strip);

    const hint = document.createElement('p');
    hint.className = 'hint';
    hint.textContent = 'Click any digraph chip to trace its input & output cells in the 5×5 matrix.';
    container.appendChild(hint);

    renderPairChipsAndHighlightPlayfair(grid);
    return;
  }

  // 2. Bitwise Visualization (XOR & Vernam)
  if (cfg.viz === 'xor' || cfg.viz === 'vernam') {
    renderBitwiseViz(input, key, currentCipher, currentMode, titleEl, metaEl, container);
    return;
  }

  // 3. Hill NxN Matrix (2x2 or 3x3)
  if (cfg.viz === 'hill') {
    const { n, values } = parseHillKey(key);
    const det = hillDetMod26(values);
    const invDet = modInv(det, 26);
    const invMatrix = hillInverseMatrix(values);

    titleEl.textContent = `Hill Key Matrix (${n} × ${n} mod 26)`;
    metaEl.textContent = `${n}×${n} · Block size ${n}`;

    const makeMatrixEl = (arr, labelText, isInv) => {
      const title = document.createElement('div');
      title.className = 'matrix-title';
      title.textContent = labelText;
      container.appendChild(title);

      const mat = document.createElement('div');
      mat.className = 'matrix-nxn' + (isInv ? ' inverse' : '');
      mat.style.gridTemplateColumns = `repeat(${n}, 62px)`;
      arr.forEach(v => {
        const sp = document.createElement('span');
        sp.textContent = v;
        mat.appendChild(sp);
      });
      container.appendChild(mat);
    };

    makeMatrixEl(values, `Key Matrix K (${n}×${n})`, false);

    const info = document.createElement('p');
    info.className = 'hint';
    info.style.textAlign = 'center';
    info.textContent = `det(K) mod 26 = ${det} · det⁻¹ mod 26 = ${invDet === -1 ? 'NONE (not invertible)' : invDet}`;
    container.appendChild(info);

    if (invMatrix) {
      makeMatrixEl(invMatrix, `Inverse Matrix K⁻¹ (${n}×${n})`, true);
    }

    const strip = document.createElement('div');
    strip.className = 'pair-strip';
    lastPairs.slice(0, 12).forEach(p => {
      const chip = document.createElement('div');
      chip.className = 'pair-chip';
      chip.innerHTML = `<span>${p.in}</span><span class="arrow">→</span><span>${p.out}</span>`;
      strip.appendChild(chip);
    });
    container.appendChild(strip);
    return;
  }

  // 4. Rail Fence Visual
  if (cfg.viz === 'railfence') {
    const rails = Math.max(2, Math.min(10, parseInt(key) || 3));
    titleEl.textContent = `Rail Fence Pattern (${rails} rails)`;
    metaEl.textContent = `${input.length} chars`;

    const clean = input;
    const railRows = Array.from({ length: rails }, () => Array(clean.length).fill(null));
    let r = 0, dir = 1;
    for (let i = 0; i < clean.length; i++) {
      railRows[r][i] = clean[i];
      if (r === 0) dir = 1;
      else if (r === rails - 1) dir = -1;
      r += dir;
    }
    const wrap = document.createElement('div');
    wrap.className = 'rail-visual';
    railRows.forEach(row => {
      const rr = document.createElement('div');
      rr.className = 'rail-row';
      row.slice(0, 40).forEach(ch => {
        const cell = document.createElement('div');
        cell.className = 'rail-cell ' + (ch ? 'active' : 'dim');
        cell.textContent = ch || '·';
        rr.appendChild(cell);
      });
      wrap.appendChild(rr);
    });
    container.appendChild(wrap);
    return;
  }

  // 5. Columnar Table
  if (cfg.viz === 'columnar') {
    const k = (key.toUpperCase().replace(/[^A-Z]/g, '') || 'KEY').slice(0, 10);
    const order = getColumnOrder(k);
    titleEl.textContent = 'Columnar Grid & Read Order';
    metaEl.textContent = `${k.length} columns`;

    const wrap = document.createElement('div');
    wrap.className = 'column-table';

    const ordRow = document.createElement('div');
    ordRow.className = 'col-row';
    const rank = Array(k.length);
    order.forEach((colIdx, rankIdx) => { rank[colIdx] = rankIdx + 1; });
    rank.forEach(rk => {
      const box = document.createElement('div');
      box.className = 'col-box order';
      box.textContent = '#' + rk;
      ordRow.appendChild(box);
    });
    wrap.appendChild(ordRow);

    const hdrRow = document.createElement('div');
    hdrRow.className = 'col-row';
    k.split('').forEach(ch => {
      const box = document.createElement('div');
      box.className = 'col-box header';
      box.textContent = ch;
      hdrRow.appendChild(box);
    });
    wrap.appendChild(hdrRow);

    const sample = input.slice(0, k.length * 4);
    for (let r = 0; r < 4; r++) {
      const rowEl = document.createElement('div');
      rowEl.className = 'col-row';
      for (let c = 0; c < k.length; c++) {
        const idx = r * k.length + c;
        const box = document.createElement('div');
        box.className = 'col-box';
        box.textContent = sample[idx] || '·';
        rowEl.appendChild(box);
      }
      wrap.appendChild(rowEl);
    }
    container.appendChild(wrap);
    return;
  }

  // 6. Vigenère / Running Key trace
  if (cfg.viz === 'vigenere' || cfg.viz === 'runningkey') {
    titleEl.textContent = 'Key Stream Alignment';
    metaEl.textContent = currentCipher === 'vigenere' ? 'Repeating key' : 'Running key';
    const cleanKey = key.toUpperCase().replace(/[^A-Z]/g, '') || 'A';
    const cleanIn = input.toUpperCase().replace(/[^A-Z]/g, '');

    const strip = document.createElement('div');
    strip.className = 'pair-strip';
    for (let i = 0; i < Math.min(cleanIn.length, 16); i++) {
      const p = cleanIn[i];
      const kCh = cleanKey[i % cleanKey.length];
      const pVal = p.charCodeAt(0) - 65;
      const kVal = kCh.charCodeAt(0) - 65;
      const cVal = currentMode === 'encrypt'
        ? (pVal + kVal) % 26
        : (pVal - kVal + 26) % 26;
      const cCh = String.fromCharCode(cVal + 65);
      const chip = document.createElement('div');
      chip.className = 'pair-chip';
      chip.innerHTML = `<span>${p}${currentMode === 'encrypt' ? '+' : '−'}${kCh}</span><span class="arrow">→</span><span>${cCh}</span>`;
      strip.appendChild(chip);
    }
    container.appendChild(strip);
    const hint = document.createElement('p');
    hint.className = 'hint';
    hint.style.textAlign = 'center';
    hint.textContent = `Showing first ${Math.min(cleanIn.length, 16)} letters: ${currentMode === 'encrypt' ? 'Plaintext + Key → Cipher' : 'Cipher − Key → Plain'}`;
    container.appendChild(hint);
    return;
  }

  // 7. Shift / Caesar / ROT13
  if (cfg.viz === 'shift') {
    titleEl.textContent = 'Alphabet Shift Mapping';
    metaEl.textContent = `Shift = ${parseInt(key) || 13}`;
    const shift = ((parseInt(key) || 0) % 26 + 26) % 26;
    const wrap = document.createElement('div');
    wrap.className = 'pair-strip';
    ['A','B','C','D','E'].forEach(ch => {
      const mapped = shiftEncrypt(ch, shift);
      const chip = document.createElement('div');
      chip.className = 'pair-chip active';
      chip.innerHTML = `<span>${ch}</span><span class="arrow">→</span><span>${mapped}</span>`;
      wrap.appendChild(chip);
    });
    container.appendChild(wrap);
    return;
  }
}

/* ---- Bitwise Visualization Builder (XOR & Vernam) ---- */
function renderBitwiseViz(input, key, cipherType, mode, titleEl, metaEl, container) {
  const kStr = key || 'KEY';
  titleEl.textContent = mode === 'encrypt'
    ? `Bitwise XOR Trace (${cipherType === 'vernam' ? 'Binary OTP' : 'Hex XOR'})`
    : `Bitwise XOR Decryption Trace`;
  metaEl.textContent = '8-bit Binary Matrix';

  const formula = document.createElement('div');
  formula.className = 'bit-formula';
  formula.innerHTML = `<span>Input Byte ⊕ Key Byte = Output Byte</span>`;
  container.appendChild(formula);

  const grid = document.createElement('div');
  grid.className = 'bit-viz-grid';
  container.appendChild(grid);

  function makeBitRow(label, byteVal, rowClass) {
    const row = document.createElement('div');
    row.className = `bit-row ${rowClass}`;
    const lbl = document.createElement('span');
    lbl.className = 'bit-label';
    lbl.textContent = label;
    row.appendChild(lbl);

    const cells = document.createElement('div');
    cells.className = 'bit-cells';
    const bits = (byteVal & 0xFF).toString(2).padStart(8, '0');
    for (const b of bits) {
      const c = document.createElement('span');
      c.className = 'bit-cell' + (b === '1' ? ' one' : '');
      c.textContent = b;
      cells.appendChild(c);
    }
    row.appendChild(cells);
    return row;
  }

  function addBitCard(index, inByte, keyByte, outByte, outNote) {
    const card = document.createElement('div');
    card.className = 'bit-card';

    const head = document.createElement('div');
    head.className = 'bit-card-head';
    head.innerHTML = `<span>Byte #${index + 1}</span><span>${outNote}</span>`;
    card.appendChild(head);

    card.appendChild(makeBitRow('In', inByte, 'in'));
    card.appendChild(makeBitRow('Key', keyByte, 'key'));
    card.appendChild(makeBitRow('XOR', outByte, 'out'));
    grid.appendChild(card);
  }

  const MAX_CARDS = 6;

  if (mode === 'encrypt') {
    for (let i = 0; i < Math.min(input.length, MAX_CARDS); i++) {
      const ch = input[i];
      const inByte = ch.charCodeAt(0);
      const keyCh = kStr[i % kStr.length];
      const keyByte = keyCh.charCodeAt(0);
      const outByte = inByte ^ keyByte;
      const note = `${ch} (${inByte}) ⊕ ${keyCh} (${keyByte}) → 0x${outByte.toString(16).toUpperCase().padStart(2, '0')}`;
      addBitCard(i, inByte, keyByte, outByte, note);
    }
  } else {
    let chunks = [];
    if (cipherType === 'xor') {
      chunks = input.trim().split(/\s+/).filter(Boolean).map(h => parseInt(h, 16));
    } else {
      chunks = input.trim().split(/\s+/).filter(Boolean).map(b => parseInt(b, 2));
    }
    const valid = chunks.filter(n => !isNaN(n));
    for (let i = 0; i < Math.min(valid.length, MAX_CARDS); i++) {
      const inByte = valid[i] & 0xFF;
      const keyCh = kStr[i % kStr.length];
      const keyByte = keyCh.charCodeAt(0);
      const outByte = inByte ^ keyByte;
      const outCh = String.fromCharCode(outByte);
      const note = `0x${inByte.toString(16).toUpperCase().padStart(2, '0')} ⊕ ${keyCh} (${keyByte}) → '${outCh}' (${outByte})`;
      addBitCard(i, inByte, keyByte, outByte, note);
    }
  }

  const hint = document.createElement('p');
  hint.className = 'hint';
  hint.style.textAlign = 'center';
  hint.textContent = `Showing first ${Math.min(MAX_CARDS, mode === 'encrypt' ? input.length : 6)} bytes. 1-bits are highlighted so you can see each XOR flip.`;
  container.appendChild(hint);
}

/* ---- Playfair Pair Chips ---- */
function renderPairChipsAndHighlightPlayfair(grid) {
  const strip = document.getElementById('pair-strip');
  if (!strip) return;
  strip.innerHTML = '';
  if (!lastPairs.length) return;

  lastPairs.forEach((p, idx) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'pair-chip';
    btn.innerHTML = `<span>${p.in}</span><span class="arrow">→</span><span>${p.out}</span>`;
    btn.addEventListener('click', () => highlightPlayfairPair(grid, idx));
    strip.appendChild(btn);
  });
  highlightPlayfairPair(grid, 0);
}

function highlightPlayfairPair(grid, index) {
  const cells = document.querySelectorAll('#grid .grid-cell');
  if (!cells.length) return;

  cells.forEach(c => c.classList.remove('hl-in', 'hl-out'));
  document.querySelectorAll('.pair-chip').forEach((chip, i) =>
    chip.classList.toggle('active', i === index)
  );

  const p = lastPairs[index];
  if (!p) return;

  const mark = (letters, cls) => {
    letters.split('').forEach(ch => {
      const pos = findPosInGrid(grid, ch === 'J' ? 'I' : ch);
      if (pos) cells[pos.r * 5 + pos.c].classList.add(cls);
    });
  };
  mark(p.in, 'hl-in');
  mark(p.out, 'hl-out');
}

/* ============================================================
   6. DOCS RENDERER
   ============================================================ */
function renderDocs(cipherKey) {
  const cfg = CIPHER_CONFIG[cipherKey];
  const doc = DOCS[cipherKey];

  document.getElementById('how-title').textContent = `How ${cfg.name} Works`;
  document.getElementById('how-content').innerHTML = `
    <div class="step-list">
      ${doc.how.map((s, i) => `
        <div class="step">
          <div class="step-num">${i + 1}</div>
          <div class="step-body">
            <h4>${s.title}</h4>
            <p>${s.text}</p>
          </div>
        </div>
      `).join('')}
    </div>
    <div class="callout callout-info">
      <strong>Example:</strong> ${doc.example}
    </div>
  `;

  document.getElementById('limits-title').textContent = `${cfg.name} — Limitations & Drawbacks`;
  document.getElementById('limits-content').innerHTML = `
    <div class="feature-grid">
      ${doc.limitations.map(l => `
        <div class="feature-card">
          <h4>${l.title}</h4>
          <p>${l.text}</p>
        </div>
      `).join('')}
    </div>
  `;

  document.getElementById('attacks-title').textContent = `Attacks on ${cfg.name}`;
  document.getElementById('attacks-content').innerHTML = `
    <div class="attack-grid">
      ${doc.attacks.map(a => `
        <div class="attack-card">
          <div class="attack-head">
            <span class="attack-tag">${a.tag}</span>
            <h4>${a.title}</h4>
          </div>
          <p>${a.text}</p>
          ${a.note ? `<p class="attack-note">${a.note}</p>` : ''}
        </div>
      `).join('')}
    </div>
  `;

  document.getElementById('defense-title').textContent = `${cfg.name} — Countermeasures`;
  document.getElementById('defense-content').innerHTML = `
    <div class="measure-list">
      ${doc.defense.map(d => `
        <div class="measure">
          <div class="measure-icon">🛡️</div>
          <div>
            <h4>${d.title}</h4>
            <p>${d.text}</p>
          </div>
        </div>
      `).join('')}
    </div>
  `;

  document.getElementById('apps-title').textContent = `${cfg.name} — Real-World Applications`;
  document.getElementById('apps-content').innerHTML = `
    <div class="app-list">
      ${doc.apps.map(a => `
        <div class="app-item">
          <div class="app-icon">🌐</div>
          <div>
            <h4>${a.title}</h4>
            <p>${a.text}</p>
          </div>
        </div>
      `).join('')}
    </div>
    <div class="callout callout-info">
      <strong>Takeaway:</strong> ${cfg.name} is an important part of cryptographic history and education, but for modern sensitive data always use authenticated encryption like AES-GCM or ChaCha20-Poly1305.
    </div>
  `;
}

/* ============================================================
   7. NAVIGATION & INIT
   ============================================================ */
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

function generateRandomOTP() {
  const len = Math.max(4, document.getElementById('input').value.length || 8);
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  for (let i = 0; i < len; i++) out += chars[Math.floor(Math.random() * chars.length)];
  document.getElementById('key-input').value = out;
  processText();
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('cipher-select').addEventListener('change', e => {
    loadCipher(e.target.value);
  });

  document.querySelectorAll('.nav-tab').forEach(tab => {
    tab.addEventListener('click', () => switchView(tab.dataset.view));
  });

  document.querySelectorAll('.mode-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      setMode(btn.dataset.mode);
      processText();
    });
  });

  document.getElementById('process-btn').addEventListener('click', processText);
  document.getElementById('random-key-btn').addEventListener('click', generateRandomOTP);

  document.getElementById('key-input').addEventListener('input', () => {
    if (document.getElementById('output').value || currentCipher === 'playfair') {
      processText();
    } else {
      renderVisualization('');
    }
  });

  document.getElementById('input').addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      processText();
    }
  });

  document.getElementById('input').addEventListener('input', updateCharCount);

  document.getElementById('copy-btn').addEventListener('click', () => {
    const output = document.getElementById('output');
    if (!output.value) return;
    navigator.clipboard.writeText(output.value).then(() => {
      const btn = document.getElementById('copy-btn');
      btn.classList.add('copied');
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.classList.remove('copied'); btn.textContent = 'Copy'; }, 1500);
    });
  });

  loadCipher('playfair');
});