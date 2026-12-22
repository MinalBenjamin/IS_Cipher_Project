<<<<<<< HEAD
# Playfair Cipher — Interactive Tool & Guide

An interactive web-based **Playfair Cipher** tool and educational guide built for my **Information Security** coursework.

It combines a live digraph encryption/decryption utility with a visual step-by-step walkthrough of how the cipher works, its weaknesses, and its real-world context.

🔗 **Live Demo:** [minalbenjamin.github.io/IS_PlayFair_Cipher_Project](https://minalbenjamin.github.io/IS_PlayFair_Cipher_Project/)

---

## Features

- **Interactive Cipher Tool:** Switch seamlessly between **Encrypt** and **Decrypt** modes with a live character counter and one-click **Copy** for ciphertext.

- **Live 5×5 Key Grid:** Automatically builds and updates the Playfair matrix as you type a keyword (removing duplicate letters and merging `J → I`).

- **Visual Digraph Tracing:** Displays each processed digraph as an interactive chip—click any chip to trace how input letters map to output letters directly across the 5×5 grid.

- **Educational Sections:**

  - **How It Works:** Breaks down key scheduling, plaintext preprocessing, the three encryption rules (Same Row, Same Column, Rectangle), decryption rules, and a worked example (`MONARCHY` + `INSTRUMENTS` → `GATLMZCLRQXA`).

  - **Limitations & Drawbacks:** Covers A–Z constraints, I/J ambiguity, weak diffusion, small fixed key space, lack of integrity checks, and manual error-proneness.

  - **Attacks on Playfair:** Explains digraph frequency analysis, known-plaintext attacks, brute-force keyword search, and structural pattern recognition.

  - **Countermeasures:** Highlights long random keywords, key rotation, 6×6 grid extensions, secure key exchange (Diffie–Hellman), chaotic-map randomness, and layering with modern algorithms like AES or ChaCha20.

  - **Real-World Applications:** Notes historical military use (WWI/WWII), cryptography education, cryptanalysis research, constrained embedded systems, and CTF puzzles.

---

## How to Run Locally

1. Clone the repository:

```bash
git clone [https://github.com/MinalBenjamin/IS_PlayFair_Cipher_Project.git](https://github.com/MinalBenjamin/IS_PlayFair_Cipher_Project.git)
cd IS_PlayFair_Cipher_Project
```

2. Open `index.html` in your web browser (or use the Live Server extension in VS Code).

---

## Example

- **Keyword:** `MONARCHY`

- **Plaintext:** `INSTRUMENTS` (split into `IN ST RU ME NT SX`)

- **Ciphertext:** `GATLMZCLRQXA`

---

## Educational Disclaimer

The Playfair cipher is a **classical symmetric cipher** built here purely for learning and demonstration.

It should not be used to protect sensitive or real-world data.

---

## Author

- **Minal Benjamin** — BS Software Engineering, University of Gujrat
=======
# Cipher Methods

InfoSec project implementing **11 classical and bitwise ciphers** in one interactive web app. Each cipher includes encrypt/decrypt tools, live visualizations, and documentation covering how it works, limitations, attacks, countermeasures, and real-world applications.

### 🔗 Live Demo
[https://minalbenjamin.github.io/IS_PlayFair_Cipher_Project/](https://minalbenjamin.github.io/IS_PlayFair_Cipher_Project/)

### 🔐 Included Ciphers
- **Substitution:** Shift, ROT13, Caesar, Vigenère
- **Transposition:** Rail Fence, Columnar Transposition
- **Bitwise / Stream:** XOR, Vernam (One-Time Pad)
- **Matrix / Polygraphic:** Hill (2×2 & 3×3), Playfair (5×5)
- **Key-Text:** Book / Running Key

### ✨ Features
- Encrypt & Decrypt modes for every cipher
- Live visualizations (Playfair 5×5 grid, Hill matrix + inverse, Rail Fence, Columnar table, XOR/Vernam 8-bit trace)
- Full study tabs: How It Works, Limitations, Attacks, Countermeasures, Applications
- Copy output, live character counter, responsive lilac UI
- Fully client-side (no backend)

### 📁 Files
- `index.html` — layout and navigation
- `style.css` — flat lilac theme and responsive styling
- `script.js` — cipher logic, visualizations, and documentation data

### 🚀 Run Locally
Download the repo and open `index.html` in any browser.

### 👤 Author
**Minal Benjamin** — [@MinalBenjamin](https://github.com/MinalBenjamin)
>>>>>>> ed9befe (adding all the cipher methods)
