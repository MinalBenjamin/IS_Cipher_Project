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
