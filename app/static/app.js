"use strict";

// Mengambil library kriptografi dari hybrid.js
const $ = (id) => document.getElementById(id);
const H = window.HybridCrypto;

let pubKey = null;
let privKey = null;


// ======================================
// DRAG AND DROP FILE
// ======================================

const uploadArea = document.querySelector(".upload-area");
const fileInput = $("fileIn");
const chooseButton = $("btnChooseFile");
const selectedFile = $("selectedFile");

// Klik tombol pilih file
chooseButton.onclick = () => {
    fileInput.click();
};

// Menampilkan informasi file
function showSelectedFile(file) {
    if (!file) {
        selectedFile.textContent = "Belum ada file yang dipilih";
        selectedFile.classList.remove("has-file");
        return;
    }

    selectedFile.textContent =
        `${file.name} (${fmt(file.size)})`;

    selectedFile.classList.add("has-file");
}

// Ketika file dipilih
fileInput.onchange = () => {
    showSelectedFile(fileInput.files[0]);
};

// Ketika file diseret ke area upload
uploadArea.addEventListener("dragover", (e) => {
    e.preventDefault();
    uploadArea.classList.add("drag-over");
});

// Ketika file keluar dari area upload
uploadArea.addEventListener("dragleave", (e) => {
    if (!uploadArea.contains(e.relatedTarget)) {
        uploadArea.classList.remove("drag-over");
    }
});

// Ketika file dilepaskan
uploadArea.addEventListener("drop", (e) => {
    e.preventDefault();
    uploadArea.classList.remove("drag-over");

    const files = e.dataTransfer.files;

    if (!files.length) return;

    fileInput.files = files;
    showSelectedFile(files[0]);
});

// Format ukuran file
const fmt = (n) =>
  n < 1024
    ? n + " B"
    : n < 1048576
      ? (n / 1024).toFixed(1) + " KB"
      : (n / 1048576).toFixed(2) + " MB";

// Drag and drop untuk kunci privat
const keyUploadArea = $("keyUploadArea");
const keyInput = $("privIn");
const chooseKeyButton = $("btnChooseKey");
const selectedKey = $("selectedKey");

// Tombol memilih file kunci privat
chooseKeyButton.onclick = () => keyInput.click();

// Menampilkan nama file yang dipilih
function showSelectedKey(file) {
  if (!file) {
    selectedKey.textContent = "Belum ada kunci privat yang dipilih";
    selectedKey.classList.remove("has-file");
    return;
  }

  selectedKey.textContent = `${file.name} (${fmt(file.size)})`;
  selectedKey.classList.add("has-file");
}

// Ketika file dipilih melalui tombol
keyInput.onchange = () => {
  showSelectedKey(keyInput.files[0]);
};

// Ketika file diseret ke area
keyUploadArea.addEventListener("dragover", (e) => {
  e.preventDefault();
  keyUploadArea.classList.add("drag-over");
});

keyUploadArea.addEventListener("dragleave", (e) => {
  if (!keyUploadArea.contains(e.relatedTarget)) {
    keyUploadArea.classList.remove("drag-over");
  }
});

keyUploadArea.addEventListener("drop", (e) => {
  e.preventDefault();
  keyUploadArea.classList.remove("drag-over");

  const file = e.dataTransfer.files[0];

  if (!file) return;

  if (!file.name.toLowerCase().endsWith(".pem")) {
    selectedKey.textContent = "Format file harus .pem";
    selectedKey.classList.remove("has-file");
    keyInput.value = "";
    return;
  }

  const dataTransfer = new DataTransfer();
  dataTransfer.items.add(file);
  keyInput.files = dataTransfer.files;

  showSelectedKey(file);

  // Jalankan proses pemuatan kunci privat yang sudah ada
  keyInput.dispatchEvent(new Event("change", { bubbles: true }));
});

// Komunikasi dengan Flask API
const api = async (url, opt = {}) => {
  const r = await fetch(url, opt);

  const j = r.headers.get("content-type")?.includes("json")
    ? await r.json()
    : r;

  if (!r.ok) {
    throw new Error(j.error || r.statusText);
  }

  return j;
};

// Mengunduh file
const saveBlob = (data, name) => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([data]));
  a.download = name;
  a.click();

  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
};


// ======================================
// REGISTRASI
// ======================================

$("btnReg").onclick = async () => {
  try {
    $("authMsg").textContent =
      "Membuat kunci RSA-2048 di browser...";

    const kp = await H.generateKeyPair(2048);

    await api("/api/register", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        username: $("u").value,
        password: $("p").value,
        public_key: kp.publicPem
      })
    });

    saveBlob(
      kp.privatePem,
      $("u").value + "_private.pem"
    );

    privKey = kp.privateKey;

    $("authMsg").innerHTML =
      '<span class="ok">Terdaftar. File kunci privat sudah diunduh - simpan aman.</span>';

    await login();

  } catch (e) {
    $("authMsg").innerHTML =
      '<span class="bad">' + e.message + "</span>";
  }
};


// ======================================
// LOGIN
// ======================================

$("btnLogin").onclick = () => {
  login().catch((e) => {
    $("authMsg").innerHTML =
      '<span class="bad">' + e.message + "</span>";
  });
};

async function login() {
  const j = await api("/api/login", {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      username: $("u").value,
      password: $("p").value
    })
  });

  pubKey = await H.importPublic(j.public_key);

  $("auth").hidden = true;
  $("work").hidden = false;

  if (privKey) {
    $("keyMsg").innerHTML =
      '<span class="ok">Kunci privat aktif di memori.</span>';
  }

  refresh();
}


// ======================================
// LOGOUT
// ======================================

$("btnOut").onclick = async () => {
  await api("/api/logout", {
    method: "POST"
  });

  location.reload();
};


// ======================================
// MEMUAT KUNCI PRIVAT
// ======================================

$("privIn").onchange = async (e) => {
  try {
    privKey = await H.importPrivate(
      await e.target.files[0].text()
    );

    $("keyMsg").innerHTML =
      '<span class="ok">Kunci privat dimuat.</span>';

  } catch {
    $("keyMsg").innerHTML =
      '<span class="bad">File kunci tidak valid.</span>';
  }
};


// ======================================
// UPLOAD DAN ENKRIPSI FILE
// ======================================

$("btnUp").onclick = async () => {
  const f = $("fileIn").files[0];

  if (!f) return;

  try {
    const t0 = performance.now();

    const blob = await H.encrypt(
      new Uint8Array(await f.arrayBuffer()),
      pubKey
    );

    const t1 = performance.now();

    const fd = new FormData();

    fd.append("file", new Blob([blob]), "x");
    fd.append("name", f.name);
    fd.append("plain_size", f.size);

    await api("/api/files", {
      method: "POST",
      body: fd
    });

    $("upMsg").innerHTML =
      `<span class="ok">Terunggah.</span> Enkripsi ${(t1 - t0).toFixed(0)} ms, ukuran ${fmt(f.size)} -> ${fmt(blob.length)}.`;

    refresh();

  } catch (e) {
    $("upMsg").innerHTML =
      '<span class="bad">' + e.message + "</span>";
  }
};


// ======================================
// MENAMPILKAN DAFTAR FILE
// ======================================

async function refresh() {
  const { files } = await api("/api/files");

  const tb = $("rows");
  tb.innerHTML = "";

  for (const f of files) {
    const tr = document.createElement("tr");

    tr.innerHTML = `
      <td></td>
      <td>${fmt(f.plain_size)}</td>
      <td>${fmt(f.enc_size)}</td>
      <td><code>${f.sha256.slice(0, 16)}...</code></td>
      <td></td>
    `;

    tr.children[0].textContent = f.name;

    // Tombol download
    const b1 = Object.assign(
      document.createElement("button"),
      { textContent: "Unduh & dekripsi" }
    );

    // Tombol hapus
    const b2 = Object.assign(
      document.createElement("button"),
      {
        textContent: "Hapus",
        className: "sec"
      }
    );

    // ==================================
    // DOWNLOAD DAN DEKRIPSI
    // ==================================

    b1.onclick = async () => {
      if (!privKey) {
        $("dlMsg").innerHTML =
          '<span class="bad">Muat kunci privat dulu.</span>';

        return;
      }

      try {
        const response = await api(
          `/api/files/${f.id}/download`
        );

        const enc = new Uint8Array(
          await response.arrayBuffer()
        );

        const t0 = performance.now();

        const plain = await H.decrypt(enc, privKey);

        saveBlob(plain, f.name);

        $("dlMsg").innerHTML =
          `<span class="ok">Dekripsi berhasil</span> (${(performance.now() - t0).toFixed(0)} ms, tag GCM valid).`;

      } catch (e) {
        $("dlMsg").innerHTML =
          '<span class="bad">' + e.message + "</span>";
      }
    };


    // ==================================
    // HAPUS FILE
    // ==================================

    b2.onclick = async () => {
      try {
        await api(`/api/files/${f.id}`, {
          method: "DELETE"
        });

        refresh();

      } catch (e) {
        $("dlMsg").innerHTML =
          '<span class="bad">' + e.message + "</span>";
      }
    };

    tr.children[4].append(b1, " ", b2);

    tb.append(tr);
  }
}
