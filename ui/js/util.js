// Pure helpers shared by the UI and its Node tests (no DOM, no Tauri).
"use strict";

(function (root) {
  // Rough entropy estimate: character pool × length, with penalties for repetition and common
  // patterns. It is advice only; the only hard rule is a minimum length of 8.
  const COMMON = ["password", "parola", "sifre", "şifre", "123456", "qwerty", "letmein", "admin", "iloveyou", "welcome"];
  function strength(pw) {
    if (!pw) return 0;
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
    const unique = new Set(pw).size;
    let bits = Math.log2(Math.max(pool, 2)) * Math.min(pw.length, unique * 2);
    const lower = pw.toLowerCase();
    if (COMMON.some((c) => lower.includes(c))) bits -= 20;
    if (/^(.)\1+$/.test(pw)) bits = 0;
    if (pw.length < 8) return 1;
    if (bits < 45) return 1;
    if (bits < 60) return 2;
    if (bits < 80) return 3;
    return 4;
  }

  function newer(a, b) {
    const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      if ((pb[i] || 0) > (pa[i] || 0)) return true;
      if ((pb[i] || 0) < (pa[i] || 0)) return false;
    }
    return false;
  }

  // Vault entries as a folder tree: parents before children, folders before files, names in
  // natural order. Folders that only exist as a path prefix get a stand-in row ({virtual: true}).
  // Rows inside a folder listed in `collapsed` ("a/b" form) are left out.
  function tree(entries, collapsed) {
    const parts = (p) => p.replace(/[\\/]+$/, "").split(/[\\/]/);
    const rows = entries.map((e) => ({ e, key: parts(e.path) }));
    const dirs = new Set(rows.filter((r) => r.e.is_dir).map((r) => r.key.join("/")));
    for (const r of rows.slice()) {
      for (let i = 1; i < r.key.length; i++) {
        const k = r.key.slice(0, i).join("/");
        if (!dirs.has(k)) { dirs.add(k); rows.push({ e: { path: k, is_dir: true, virtual: true }, key: r.key.slice(0, i) }); }
      }
    }
    const folderAt = (r, i) => r.key.length > i + 1 || r.e.is_dir;
    rows.sort((a, b) => {
      for (let i = 0; i < Math.min(a.key.length, b.key.length); i++) {
        if (a.key[i] === b.key[i]) continue;
        const fa = folderAt(a, i), fb = folderAt(b, i);
        if (fa !== fb) return fa ? -1 : 1;
        return a.key[i].localeCompare(b.key[i], undefined, { numeric: true, sensitivity: "base" });
      }
      return a.key.length - b.key.length;
    });
    const hidden = (key) => key.some((_, i) => i < key.length - 1 && collapsed.has(key.slice(0, i + 1).join("/")));
    return rows.filter((r) => !hidden(r.key))
      .map((r) => ({ entry: r.e, path: r.key.join("/"), name: r.key[r.key.length - 1], depth: r.key.length - 1 }));
  }

  const api = { strength, newer, tree };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.PVUtil = api;
})(typeof window !== "undefined" ? window : globalThis);
