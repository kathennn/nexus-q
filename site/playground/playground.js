const $ = (id) => document.getElementById(id);
const encoder = new TextEncoder();
let wasm = null;
let signingPair = null;
let sealedPair = null;
let sealedArtifact = null;
let lastSignature = null;
const decoder = new TextDecoder();

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
function setStatus(id, message, kind = "") {
  const el = $(id);
  el.textContent = message;
  el.className = `result-status ${kind}`.trim();
}
function setKeyState(id, message, ready = false) {
  const el = $(id);
  el.innerHTML = `<span class="mini-dot"></span>${message}`;
  el.classList.toggle("ready", ready);
}
function enable(id, value = true) { $(id).disabled = !value; }
function errorCode(error) {
  const text = String(error?.message ?? error);
  const match = text.match(/invalid_context|invalid_artifact|open_failed/);
  return match ? match[0] : text;
}
function copyText(text) {
  if (navigator.clipboard?.writeText) return navigator.clipboard.writeText(text);
  const area = document.createElement("textarea");
  area.value = text;
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.append(area);
  area.select();
  const copied = document.execCommand("copy");
  area.remove();
  if (!copied) throw new Error("Clipboard access is unavailable in this browser.");
  return Promise.resolve();
}

// Uniform sampling over the selected alphabet; do not use Math.random() for secrets.
function secureIndex(max) {
  const range = 0x100000000;
  const ceiling = Math.floor(range / max) * max;
  const sample = new Uint32Array(1);
  do { crypto.getRandomValues(sample); } while (sample[0] >= ceiling);
  return sample[0] % max;
}
function generatePassword() {
  if (!globalThis.crypto?.getRandomValues) throw new Error("Web Crypto is required. Use a secure context (HTTPS or localhost).");
  const length = Number($("password-length").value);
  const groups = [];
  if ($("pw-upper").checked) groups.push("ABCDEFGHJKLMNPQRSTUVWXYZ");
  if ($("pw-lower").checked) groups.push("abcdefghijkmnopqrstuvwxyz");
  if ($("pw-numbers").checked) groups.push("23456789");
  if ($("pw-symbols").checked) groups.push("!@#$%^&*()-_=+[]{}:,.?");
  if (!groups.length) throw new Error("Select at least one character set.");
  if (length < groups.length) throw new Error("Password length must be at least the number of selected character sets.");
  const alphabet = groups.join("");
  const chars = groups.map((group) => group[secureIndex(group.length)]);
  while (chars.length < length) chars.push(alphabet[secureIndex(alphabet.length)]);
  // Fisher–Yates shuffle with unbiased cryptographic indices.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return { password: chars.join(""), alphabetSize: alphabet.length, length };
}

const tabs = [...document.querySelectorAll(".tab")];
function activateTab(tab) {
  for (const item of tabs) {
    const active = item === tab;
    item.classList.toggle("active", active);
    item.setAttribute("aria-selected", String(active));
    item.tabIndex = active ? 0 : -1;
    const panel = $(item.getAttribute("aria-controls"));
    panel.hidden = !active;
    panel.classList.toggle("hidden", !active);
  }
}
for (const [index, tab] of tabs.entries()) {
  tab.addEventListener("click", () => activateTab(tab));
  tab.addEventListener("keydown", (event) => {
    const next = {
      ArrowLeft: (index + tabs.length - 1) % tabs.length,
      ArrowRight: (index + 1) % tabs.length,
      Home: 0,
      End: tabs.length - 1
    }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    activateTab(tabs[next]);
    tabs[next].focus();
  });
}
$("try-file-encryption").addEventListener("click", () => {
  const tab = $("tab-file");
  activateTab(tab);
  requestAnimationFrame(() => tab.focus({ preventScroll: true }));
});

const FILE_CONTEXT = "nexus-q-playground-file-v1";
const FILE_LIMIT = 16 * 1024 * 1024;
const fileDrop = $("file-drop");
const fileInput = $("file-input");
let selectedFile = null;
let filePair = null;
let fileArtifact = null;
let originalName = "";
let fileBusy = false;

function updateFileControls() {
  const ready = Boolean(wasm) && !fileBusy;
  enable("file-input", ready);
  enable("file-sample", ready);
  enable("file-seal", ready && Boolean(selectedFile));
  enable("file-open", ready && Boolean(fileArtifact));
  enable("file-clear", ready && Boolean(selectedFile || fileArtifact));
}
function clearFileDownload(id) {
  const link = $(id);
  if (link.hasAttribute("href")) URL.revokeObjectURL(link.href);
  link.removeAttribute("href");
  link.hidden = true;
}
function setFileDownload(id, bytes, name) {
  clearFileDownload(id);
  const link = $(id);
  link.href = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  link.download = name;
  link.hidden = false;
}
function clearFileState() {
  clearFileDownload("file-download-sealed");
  clearFileDownload("file-download-opened");
  filePair?.free();
  filePair = null;
  fileArtifact = null;
  selectedFile = null;
  originalName = "";
  $("file-details").textContent = "No file selected.";
}
function selectFile(files) {
  if (!wasm || fileBusy || !files.length) return;
  if (files.length !== 1 || files[0].size > FILE_LIMIT) {
    setStatus("file-result", "Choose one regular file up to 16 MiB. The current selection has not changed.", "error");
    return;
  }
  clearFileState();
  selectedFile = files[0];
  originalName = selectedFile.name;
  $("file-details").textContent = `${originalName} · ${selectedFile.size.toLocaleString("en")} bytes`;
  setStatus("file-result", "File selected. Encrypt it locally to try Sealed v1.");
  updateFileControls();
}
fileInput.addEventListener("change", () => {
  selectFile(fileInput.files);
  fileInput.value = "";
});
$("file-sample").addEventListener("click", () => {
  selectFile([new File(["NEXUS-Q Playground: this sample stays in your browser.\n"], "nexus-q-sample.txt")]);
});
fileDrop.addEventListener("dragover", (event) => {
  if (!event.dataTransfer.types.includes("Files")) return;
  event.preventDefault();
  event.dataTransfer.dropEffect = wasm && !fileBusy ? "copy" : "none";
  fileDrop.toggleAttribute("data-dragging", Boolean(wasm) && !fileBusy);
});
fileDrop.addEventListener("dragleave", (event) => {
  if (!fileDrop.contains(event.relatedTarget)) fileDrop.removeAttribute("data-dragging");
});
fileDrop.addEventListener("drop", (event) => {
  event.preventDefault();
  fileDrop.removeAttribute("data-dragging");
  const items = [...event.dataTransfer.items];
  if (items.some((item) => item.webkitGetAsEntry?.()?.isDirectory)) {
    if (wasm && !fileBusy) setStatus("file-result", "Choose one file, not a folder.", "error");
    return;
  }
  selectFile(event.dataTransfer.files);
});
$("file-clear").addEventListener("click", () => {
  clearFileState();
  updateFileControls();
  setStatus("file-result", "File and session key cleared. Choose a new test file.");
});
$("file-seal").addEventListener("click", async () => {
  if (!wasm || !selectedFile || fileBusy) return;
  fileBusy = true;
  updateFileControls();
  setStatus("file-result", "Reading and encrypting locally…");
  let plaintext;
  let pair;
  try {
    plaintext = new Uint8Array(await selectedFile.arrayBuffer());
    pair = wasm.WasmSealedRecipientKeyPair.generate();
    const artifact = wasm.sealed_seal(pair.public_key(), FILE_CONTEXT, plaintext);
    setFileDownload("file-download-sealed", artifact, "nexus-q-demo.sealed");
    fileArtifact = artifact;
    filePair = pair;
    pair = null;
    selectedFile = null;
    setStatus("file-result", `Encrypted locally · ${artifact.length.toLocaleString("en")} bytes. Open it before leaving this page.`, "success");
  } catch {
    setStatus("file-result", "Could not encrypt this file. No encrypted output was created. Try the sample file or choose another file.", "error");
  } finally {
    plaintext?.fill(0);
    pair?.free();
    fileBusy = false;
    updateFileControls();
  }
});
$("file-open").addEventListener("click", () => {
  if (!filePair || !fileArtifact) return;
  let plaintext;
  try {
    plaintext = filePair.open(FILE_CONTEXT, fileArtifact);
    setFileDownload("file-download-opened", plaintext, originalName);
    setStatus("file-result", `Opened locally · ${plaintext.length.toLocaleString("en")} bytes recovered.`, "success");
  } catch {
    clearFileDownload("file-download-opened");
    setStatus("file-result", "Could not open the encrypted file with this session key. No download was created.", "error");
  } finally {
    plaintext?.fill(0);
  }
});

$("sign-message").addEventListener("input", (event) => {
  $("message-length").textContent = `${encoder.encode(event.target.value).length} / 4096 bytes`;
});
$("generate-sign-key").addEventListener("click", () => {
  try {
    if (signingPair) signingPair.free();
    signingPair = wasm.WasmMlDsa65KeyPair.generate();
    lastSignature = null;
    $("sign-public-key").textContent = bytesToHex(signingPair.public_key());
    $("sign-signature").textContent = "Sign a message to generate a detached signature.";
    enable("sign-message-btn");
    enable("verify-signature-btn", false);
    enable("tamper-signature-btn", false);
    document.querySelector('[data-copy="sign-public-key"]').disabled = false;
    document.querySelector('[data-copy="sign-signature"]').disabled = true;
    setKeyState("sign-key-state", "ML-DSA-65 key pair ready · private key remains in WASM", true);
    setStatus("sign-result", "Key pair generated successfully.", "success");
  } catch (error) { setStatus("sign-result", error.message, "error"); }
});
$("sign-message-btn").addEventListener("click", () => {
  try {
    if (!signingPair) throw new Error("Generate a key pair first.");
    const message = encoder.encode($("sign-message").value);
    const signature = signingPair.sign(message);
    lastSignature = signature;
    $("sign-signature").textContent = bytesToHex(signature);
    document.querySelector('[data-copy="sign-signature"]').disabled = false;
    enable("verify-signature-btn");
    enable("tamper-signature-btn");
    setStatus("sign-result", `Signature created (${signature.length} bytes). Ready to verify.`, "success");
  } catch (error) { setStatus("sign-result", error.message, "error"); }
});
$("verify-signature-btn").addEventListener("click", () => {
  try {
    if (!signingPair || !lastSignature) throw new Error("Create a signature first.");
    const valid = wasm.ml_dsa_65_verify(signingPair.public_key(), encoder.encode($("sign-message").value), lastSignature);
    setStatus("sign-result", valid ? "VALID — signature matches the current message." : "INVALID — message or signature does not match.", valid ? "success" : "error");
  } catch (error) { setStatus("sign-result", error.message, "error"); }
});

$("tamper-signature-btn").addEventListener("click", () => {
  try {
    if (!lastSignature) throw new Error("Create a signature first.");
    // Real tampering: flip one bit in the stored signature bytes, then let
    // ML-DSA verification itself reject it. Sign again to restore a valid one.
    lastSignature[lastSignature.length - 1] ^= 0x01;
    $("sign-signature").textContent = bytesToHex(lastSignature);
    setStatus("sign-result", "One byte of the signature was flipped. Verify now: ML-DSA must reject it.", "error");
  } catch (error) { setStatus("sign-result", errorCode(error), "error"); }
});

$("generate-sealed-key").addEventListener("click", () => {
  try {
    if (sealedPair) sealedPair.free();
    sealedPair = wasm.WasmSealedRecipientKeyPair.generate();
    sealedArtifact = null;
    $("sealed-public-key").textContent = bytesToHex(sealedPair.public_key());
    $("sealed-artifact").textContent = "Seal a message to generate the artifact.";
    $("sealed-opened").textContent = "Open the artifact to recover the message.";
    document.querySelector('[data-copy="sealed-public-key"]').disabled = false;
    document.querySelector('[data-copy="sealed-artifact"]').disabled = true;
    enable("seal-btn");
    enable("open-btn", false);
    enable("tamper-artifact-btn", false);
    setKeyState("sealed-key-state", `Recipient key pair ready · suite 0x${wasm.sealed_suite_id().toString(16).padStart(4, "0")} · private key remains in WASM`, true);
    setStatus("sealed-result", "Recipient key pair generated. Anyone can seal to this public key; only this session can open.", "success");
  } catch (error) { setStatus("sealed-result", errorCode(error), "error"); }
});
$("seal-btn").addEventListener("click", () => {
  try {
    if (!sealedPair) throw new Error("Generate a recipient key pair first.");
    const context = $("sealed-context").value;
    const plaintext = encoder.encode($("sealed-message").value);
    // The X-Wing shared secret and AEAD key stay inside WASM; only the
    // sealed artifact crosses into JavaScript.
    sealedArtifact = wasm.sealed_seal(sealedPair.public_key(), context, plaintext);
    $("sealed-artifact").textContent = bytesToHex(sealedArtifact);
    $("sealed-opened").textContent = "Open the artifact to recover the message.";
    document.querySelector('[data-copy="sealed-artifact"]').disabled = false;
    enable("open-btn");
    enable("tamper-artifact-btn");
    setStatus("sealed-result", `Sealed (${sealedArtifact.length} bytes, context "${context}"). Ready to open.`, "success");
  } catch (error) { setStatus("sealed-result", `Sealing rejected: ${errorCode(error)}`, "error"); }
});
$("open-btn").addEventListener("click", () => {
  try {
    if (!sealedPair || !sealedArtifact) throw new Error("Seal a message first.");
    const opened = sealedPair.open($("sealed-context").value, sealedArtifact);
    $("sealed-opened").textContent = decoder.decode(opened);
    setStatus("sealed-result", "OPENED — artifact authenticated and decrypted with the recipient key.", "success");
  } catch (error) {
    $("sealed-opened").textContent = "Opening failed: no plaintext recovered.";
    setStatus("sealed-result", `REJECTED (${errorCode(error)}) — tampered artifact or wrong context/key. No plaintext was released.`, "error");
  }
});
$("tamper-artifact-btn").addEventListener("click", () => {
  try {
    if (!sealedArtifact) throw new Error("Seal a message first.");
    // Real tampering: flip one bit in the authentication tag (last byte).
    // Opening must now fail inside AES-256-GCM verification in WASM.
    sealedArtifact[sealedArtifact.length - 1] ^= 0x01;
    $("sealed-artifact").textContent = bytesToHex(sealedArtifact);
    setStatus("sealed-result", "One byte of the artifact was flipped. Open now: authentication must reject it. Seal again to restore a valid artifact.", "error");
  } catch (error) { setStatus("sealed-result", errorCode(error), "error"); }
});

$("password-length").addEventListener("input", (event) => { $("password-length-value").textContent = event.target.value; });
$("generate-password").addEventListener("click", () => {
  try {
    const result = generatePassword();
    $("password-output").textContent = result.password;
    $("password-entropy").textContent = `${result.length} characters · CSPRNG`;
    enable("copy-password");
  } catch (error) { $("password-output").textContent = error.message; $("password-entropy").textContent = ""; enable("copy-password", false); }
});
$("copy-password").addEventListener("click", async () => {
  try { await copyText($("password-output").textContent); $("password-entropy").textContent = "Copied to clipboard"; }
  catch (error) { $("password-entropy").textContent = error.message; }
});
document.querySelectorAll("[data-copy]").forEach((button) => {
  button.addEventListener("click", async () => {
    try { await copyText($(button.dataset.copy).textContent); button.textContent = "Copied"; setTimeout(() => { button.textContent = "Copy"; }, 1400); }
    catch (error) { button.textContent = "Unavailable"; }
  });
});

const challenges = [
  { question: "Which NIST standard specifies ML-DSA digital signatures?", options: ["FIPS 203", "FIPS 204", "FIPS 205"], answer: 1, explanation: "Correct. FIPS 204 standardizes ML-DSA, the Module-Lattice-Based Digital Signature Algorithm." },
  { question: "What is the primary purpose of ML-KEM?", options: ["Create digital signatures", "Establish a shared secret", "Hash a file"], answer: 1, explanation: "Correct. ML-KEM lets parties establish a shared secret using key encapsulation and decapsulation." },
  { question: "Which browser API should generate cryptographically secure random bytes?", options: ["Math.random()", "Date.now()", "crypto.getRandomValues()"], answer: 2, explanation: "Correct. Web Crypto provides cryptographically secure random values in supported secure contexts." }
];
let challengeIndex = 0;
function renderChallenge() {
  const challenge = challenges[challengeIndex];
  $("challenge-question").textContent = challenge.question;
  $("challenge-feedback").textContent = "Choose an answer to see the explanation.";
  $("challenge-options").innerHTML = "";
  challenge.options.forEach((option, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = `${String.fromCharCode(65 + index)} · ${option}`;
    button.addEventListener("click", () => {
      const correct = index === challenge.answer;
      [...$("challenge-options").children].forEach((item, itemIndex) => {
        item.disabled = true;
        if (itemIndex === challenge.answer) item.classList.add("correct");
        else if (itemIndex === index) item.classList.add("incorrect");
      });
      $("challenge-feedback").textContent = correct ? challenge.explanation : `Not quite. ${challenge.explanation}`;
    });
    $("challenge-options").append(button);
  });
  document.querySelector(".challenge-count").innerHTML = `CHALLENGE ${String(challengeIndex + 1).padStart(2, "0")} <span> / ${String(challenges.length).padStart(2, "0")}</span>`;
}
$("next-challenge").addEventListener("click", () => { challengeIndex = (challengeIndex + 1) % challenges.length; renderChallenge(); });
renderChallenge();

async function initializeWasm() {
  const strip = document.querySelector(".status-strip");
  try {
    const module = await import("/playground/pkg/nexusq_wasm.js");
    await module.default();
    wasm = module;
    strip.classList.add("ready");
    $("engine-dot").style.background = "var(--green)";
    $("engine-title").textContent = "NEXUS-Q WASM engine ready";
    $("engine-message").textContent = "Sealed v1 hybrid encryption and ML-DSA-65 operations are available locally in this browser.";
    $("engine-tag").textContent = "READY · WASM";
    ["generate-sign-key", "generate-sealed-key"].forEach((id) => enable(id));
    updateFileControls();
    setStatus("file-result", "Choose a test file or use the sample to begin.");
  } catch (error) {
    strip.classList.add("error");
    $("engine-title").textContent = "WASM engine not built for this local preview yet";
    $("engine-message").textContent = "The interface is ready, but the compiled browser module is missing. Run scripts/build-playground-wasm.sh to generate it; password generation and learning challenges still work.";
    $("engine-tag").textContent = "BUILD REQUIRED";
    setStatus("file-result", "File encryption is unavailable because the local WASM engine could not load.", "error");
    console.info("NEXUS-Q WASM module unavailable:", error);
  }
}
initializeWasm();
