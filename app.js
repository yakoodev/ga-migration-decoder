// GA Migration Decoder (otpauth-migration://) — browser-only
// 
// Внимание: не добавляй сюда аналитики/логирования по умолчанию.
// Это 2FA-секреты. Сохраняй приватность, мать её.

const $ = (sel) => document.querySelector(sel);

const urlInput = $("#urlInput");
const decodeBtn = $("#decodeBtn");
const demoBtn = $("#demoBtn");
const clearBtn = $("#clearBtn");
const statusEl = $("#status");
const resultsEl = $("#results");
const metaEl = $("#meta");

// QR from images / screenshots
const imgInput = $("#imgInput");
const dropZone = $("#dropZone");
const pasteBtn = $("#pasteBtn");
const qrCanvas = $("#qrCanvas");

// OtpMigration.proto (MigrationPayload / OtpParameters)
// Совместимо с Google Authenticator export/transfer.
const PROTO = String.raw`
syntax = "proto2";

message MigrationPayload {
  repeated OtpParameters otp_parameters = 1;
  optional int32 version = 2;
  optional int32 batch_size = 3;
  optional int32 batch_index = 4;
  optional int32 batch_id = 5;
}

message OtpParameters {
  optional bytes secret = 1;
  optional string name = 2;
  optional string issuer = 3;
  optional Algorithm algorithm = 4;
  optional DigitCount digits = 5;
  optional OtpType type = 6;
  optional int64 counter = 7;
}

enum Algorithm {
  ALGORITHM_TYPE_UNSPECIFIED = 0;
  SHA1 = 1;
  SHA256 = 2;
  SHA512 = 3;
  MD5 = 4;
}

enum DigitCount {
  DIGIT_COUNT_UNSPECIFIED = 0;
  SIX = 1;
  EIGHT = 2;
}

enum OtpType {
  OTP_TYPE_UNSPECIFIED = 0;
  HOTP = 1;
  TOTP = 2;
}
`;

const root = protobuf.parse(PROTO).root;
const MigrationPayload = root.lookupType("MigrationPayload");

function setStatus(msg, kind = "") {
  statusEl.textContent = msg;
  statusEl.className = "status" + (kind ? " " + kind : "");
}

function extractDataParam(url) {
  const idx = url.toLowerCase().indexOf("data=");
  if (idx < 0) return "";
  let rest = url.slice(idx + "data=".length);
  const amp = rest.indexOf("&");
  if (amp >= 0) rest = rest.slice(0, amp);
  return rest;
}

function fixBase64Padding(s) {
  const mod = s.length % 4;
  if (mod === 0) return s;
  return s + "=".repeat(4 - mod);
}

function normalizeBase64(s) {
  // Google обычно даёт обычный base64, но на всякий случай поддержим base64url.
  return s.replace(/-/g, "+").replace(/_/g, "/");
}

function base64ToBytes(b64) {
  // atob работает с латиницей; переводим в Uint8Array.
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function digitsToInt(d) {
  // protobufjs отдаёт enum как число (или строку, если выставить иначе)
  // DIGIT_COUNT_UNSPECIFIED=0, SIX=1, EIGHT=2
  return d === 2 ? 8 : 6;
}

function inferIssuer(name) {
  if (!name) return "";
  const colon = name.indexOf(":");
  if (colon > 0) return name.slice(0, colon).trim();
  return "";
}

function base32Encode(bytes, padWithEquals = false) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  if (!bytes || bytes.length === 0) return "";

  const outputLen = Math.ceil(bytes.length / 5) * 8;
  const out = new Array(outputLen);

  let buffer = bytes[0];
  let next = 1;
  let bitsLeft = 8;
  let outPos = 0;

  while (outPos < outputLen) {
    if (bitsLeft < 5) {
      if (next < bytes.length) {
        buffer <<= 8;
        buffer |= bytes[next++] & 0xff;
        bitsLeft += 8;
      } else {
        const pad = 5 - bitsLeft;
        buffer <<= pad;
        bitsLeft += pad;
      }
    }

    const index = (buffer >> (bitsLeft - 5)) & 0x1f;
    bitsLeft -= 5;
    out[outPos++] = alphabet[index];
  }

  let s = out.join("");
  const usefulChars = Math.ceil((bytes.length * 8) / 5);
  if (usefulChars < s.length) s = s.slice(0, usefulChars);

  if (padWithEquals) {
    const mod = s.length % 8;
    if (mod !== 0) s = s.padEnd(s.length + (8 - mod), "=");
  }

  return s;
}

function buildOtpAuthUri(otp, issuer, name, secretBase32) {
  const type = otp.type === 1 ? "hotp" : "totp"; // HOTP=1, TOTP=2

  const labelRaw = issuer ? `${issuer}:${name}` : name;
  const label = encodeURIComponent(labelRaw);

  const qs = [];
  qs.push("secret=" + encodeURIComponent(secretBase32));
  if (issuer) qs.push("issuer=" + encodeURIComponent(issuer));

  // algorithm: 0=unspecified; 1=SHA1; 2=SHA256; 3=SHA512; 4=MD5
  if (otp.algorithm && otp.algorithm !== 0) {
    const algName = ["ALGORITHM_TYPE_UNSPECIFIED", "SHA1", "SHA256", "SHA512", "MD5"][otp.algorithm] || "SHA1";
    qs.push("algorithm=" + encodeURIComponent(algName));
  }

  qs.push("digits=" + digitsToInt(otp.digits || 0));

  if (otp.type === 1) {
    qs.push("counter=" + String(otp.counter ?? 0));
  } else {
    qs.push("period=30");
  }

  return `otpauth://${type}/${label}?${qs.join("&")}`;
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Fallback
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  }
}

function renderOtpCard(idx, otp) {
  const secretBytes = otp.secret ? (otp.secret instanceof Uint8Array ? otp.secret : new Uint8Array(otp.secret)) : new Uint8Array();
  const secretB32 = base32Encode(secretBytes, false);

  const name = otp.name || "(no name)";
  const issuer = (otp.issuer && otp.issuer.trim()) ? otp.issuer.trim() : inferIssuer(name);

  const typeName = otp.type === 1 ? "HOTP" : "TOTP";
  const algName = ["ALGORITHM_TYPE_UNSPECIFIED", "SHA1", "SHA256", "SHA512", "MD5"][otp.algorithm || 0] || "SHA1";
  const digits = digitsToInt(otp.digits || 0);

  const otpauth = buildOtpAuthUri(otp, issuer, name, secretB32);

  const counterRow = otp.type === 1
    ? `<div class="k">counter</div><div class="mono">${escapeHtml(String(otp.counter ?? 0))}</div>`
    : "";

  const div = document.createElement("div");
  div.className = "otp";
  div.innerHTML = `
    <h3>[${idx}] ${escapeHtml(issuer || "(no issuer)")} · ${escapeHtml(name)}</h3>
    <div class="kv">
      <div class="k">issuer</div><div class="mono">${escapeHtml(issuer || "")}</div>
      <div class="k">name</div><div class="mono">${escapeHtml(name)}</div>
      <div class="k">type</div><div class="mono">${escapeHtml(typeName)}</div>
      <div class="k">algorithm</div><div class="mono">${escapeHtml(algName)}</div>
      <div class="k">digits</div><div class="mono">${escapeHtml(String(digits))}</div>
      ${counterRow}
      <div class="k">SECRET (Base32)</div><div class="mono"><code>${escapeHtml(secretB32)}</code></div>
      <div class="k">otpauth URI</div><div class="mono" style="word-break:break-all"><code>${escapeHtml(otpauth)}</code></div>
    </div>
    <div class="actions">
      <button class="secondary" data-copy="secret">Скопировать secret</button>
      <button class="secondary" data-copy="uri">Скопировать otpauth URI</button>
    </div>
  `;

  div.querySelector('[data-copy="secret"]').addEventListener("click", async () => {
    const ok = await copyToClipboard(secretB32);
    setStatus(ok ? "Секрет скопирован ✅" : "Не вышло скопировать 😕", ok ? "ok" : "bad");
  });

  div.querySelector('[data-copy="uri"]').addEventListener("click", async () => {
    const ok = await copyToClipboard(otpauth);
    setStatus(ok ? "URI скопирован ✅" : "Не вышло скопировать 😕", ok ? "ok" : "bad");
  });

  return div;
}

function decodeMigrationUrl(url) {
  const dataParam = extractDataParam(url.trim());
  if (!dataParam) throw new Error("Не нашёл параметр data= в строке.");

  const decoded = decodeURIComponent(dataParam);
  const normalized = normalizeBase64(decoded);
  const padded = fixBase64Padding(normalized);

  const bytes = base64ToBytes(padded);

  const msg = MigrationPayload.decode(bytes);
  // toObject делает обычный объект; bytes как Uint8Array
  const payload = MigrationPayload.toObject(msg, {
    longs: Number, // counter/batch_id могут быть int64 — ок для большинства случаев
    bytes: Uint8Array,
    defaults: true,
  });

  return payload;
}

function clearResults() {
  resultsEl.innerHTML = "";
  metaEl.textContent = "";
}

async function decodeQrFromImageBlob(blob) {
  if (typeof jsQR !== "function") throw new Error("jsQR не загрузился.");
  if (!blob) throw new Error("Нет картинки.");

  // createImageBitmap быстрее и надёжнее, чем <img>
  const bmp = await createImageBitmap(blob);
  const canvas = qrCanvas;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  canvas.width = bmp.width;
  canvas.height = bmp.height;
  ctx.drawImage(bmp, 0, 0);

  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const code = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: "attemptBoth",
  });

  if (!code?.data) throw new Error("QR не найден. Проверь, что на картинке реально QR и он не размазан к чёрту.");
  return code.data.trim();
}

async function handleImageBlob(blob) {
  clearResults();
  setStatus("Читаю QR…", "");

  try {
    const text = await decodeQrFromImageBlob(blob);

    if (!/otpauth-migration:\/\//i.test(text) && !/\bdata=/i.test(text)) {
      setStatus("В QR нашёлся текст, но это не похоже на otpauth-migration. Проверь, что это именно QR переноса.", "bad");
      urlInput.value = text;
      return;
    }

    urlInput.value = text;
    setStatus("QR распознан ✅", "ok");
    decodeBtn.click();
  } catch (e) {
    console.error(e);
    setStatus("Ошибка: " + (e?.message || String(e)), "bad");
  }
}

decodeBtn.addEventListener("click", () => {
  clearResults();
  setStatus("", "");

  const url = urlInput.value;
  if (!url.trim()) {
    setStatus("Вставь URL, блин.", "bad");
    return;
  }

  try {
    const payload = decodeMigrationUrl(url);

    metaEl.textContent =
      `version=${payload.version}, batch_size=${payload.batchSize}, batch_index=${payload.batchIndex}, batch_id=${payload.batchId}`;

    const list = payload.otpParameters || [];
    if (!list.length) {
      setStatus("В payload нет OTP записей.", "bad");
      return;
    }

    list.forEach((otp, i) => resultsEl.appendChild(renderOtpCard(i + 1, otp)));
    setStatus(`Готово: ${list.length} записей ✅`, "ok");
  } catch (e) {
    console.error(e);
    setStatus("Ошибка: " + (e?.message || String(e)), "bad");
  }
});

demoBtn.addEventListener("click", () => {
  // Демо не содержит реальных секретов.
  // Мы специально не генерим валидный protobuf-дамп, чтобы случайно не создать «похожий» на чей-то настоящий перенос.
  urlInput.value = "otpauth-migration://offline?data=PASTE_REAL_DATA_HERE";
  setStatus("Вставь свой data=… (демо-строка заглушка).", "");
});

clearBtn.addEventListener("click", () => {
  urlInput.value = "";
  clearResults();
  setStatus("Очищено.", "");
});

// Небольшой бонус: Ctrl+Enter — декод.
urlInput.addEventListener("keydown", (e) => {
  if (e.ctrlKey && e.key === "Enter") decodeBtn.click();
});

// --- image/screenshot support ---

imgInput?.addEventListener("change", async () => {
  const f = imgInput.files?.[0];
  if (f) await handleImageBlob(f);
  imgInput.value = ""; // чтобы можно было выбрать тот же файл ещё раз
});

// Drag & drop
if (dropZone) {
  const stop = (e) => {
    e.preventDefault();
    e.stopPropagation();
  };

  ["dragenter", "dragover"].forEach((evt) => dropZone.addEventListener(evt, (e) => {
    stop(e);
    dropZone.classList.add("drag");
  }));
  ["dragleave", "drop"].forEach((evt) => dropZone.addEventListener(evt, (e) => {
    stop(e);
    dropZone.classList.remove("drag");
  }));

  dropZone.addEventListener("drop", async (e) => {
    const f = e.dataTransfer?.files?.[0];
    if (f && f.type.startsWith("image/")) await handleImageBlob(f);
    else setStatus("Сюда нужны картинки, дружище. PNG/JPG/WebP.", "bad");
  });
}

// Ctrl+V paste images (works in most modern browsers)
window.addEventListener("paste", async (e) => {
  const items = e.clipboardData?.items;
  if (!items) return;
  for (const it of items) {
    if (it.kind === "file") {
      const f = it.getAsFile();
      if (f && f.type.startsWith("image/")) {
        await handleImageBlob(f);
        return;
      }
    }
  }
});

// Button: read from clipboard (requires user gesture + permission)
pasteBtn?.addEventListener("click", async () => {
  try {
    if (!navigator.clipboard?.read) {
      setStatus("Этот браузер не умеет читать картинки из буфера по кнопке. Жми Ctrl+V или загрузи файл.", "bad");
      return;
    }
    const items = await navigator.clipboard.read();
    for (const item of items) {
      for (const type of item.types) {
        if (type.startsWith("image/")) {
          const blob = await item.getType(type);
          await handleImageBlob(blob);
          return;
        }
      }
    }
    setStatus("В буфере нет картинки.", "bad");
  } catch (e) {
    console.error(e);
    setStatus("Не дали доступ к буферу. Ну и ладно: Ctrl+V/файл работают чаще.", "bad");
  }
});
