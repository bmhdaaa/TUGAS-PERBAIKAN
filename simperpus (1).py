"""
SIMPERPUS - Sistem Informasi Manajemen Perpustakaan (Python + Tkinter + SQLite)

Cara menjalankan di VS Code: buka file ini, lalu klik tombol Run (segitiga) atau
ketik di terminal:  python simperpus.py
Akun awal: admin / admin123   (file database perpustakaan.db dibuat otomatis)
"""
import hashlib
import hmac
import os
import sqlite3
import tkinter as tk
from datetime import date, timedelta
from tkinter import ttk, messagebox

# =====================================================================
# 1. DATABASE (4 tabel: users, buku, anggota, peminjaman)
# =====================================================================
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "perpustakaan.db")

SKEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS buku (
    id INTEGER PRIMARY KEY,
    judul TEXT NOT NULL,
    penulis TEXT NOT NULL,
    kategori TEXT,
    stok INTEGER NOT NULL CHECK (stok >= 0)
);
CREATE TABLE IF NOT EXISTS anggota (
    id INTEGER PRIMARY KEY,
    nama TEXT NOT NULL,
    kontak TEXT
);
CREATE TABLE IF NOT EXISTS peminjaman (
    id INTEGER PRIMARY KEY,
    buku_id INTEGER NOT NULL REFERENCES buku(id),
    anggota_id INTEGER NOT NULL REFERENCES anggota(id),
    tanggal_pinjam TEXT NOT NULL,
    jatuh_tempo TEXT NOT NULL,
    tanggal_kembali TEXT,
    status TEXT NOT NULL CHECK (status IN ('dipinjam','kembali','batal'))
);
"""


def get_connection():
    """Koneksi baru; PRAGMA foreign_keys wajib aktif di setiap koneksi."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_connection()
    try:
        conn.executescript(SKEMA)
        conn.commit()
    finally:
        conn.close()
    buat_admin_default()


def ringkasan():
    conn = get_connection()
    try:
        return {
            "judul": conn.execute("SELECT COUNT(*) FROM buku").fetchone()[0],
            "stok": conn.execute("SELECT COALESCE(SUM(stok),0) FROM buku").fetchone()[0],
            "anggota": conn.execute("SELECT COUNT(*) FROM anggota").fetchone()[0],
            "aktif": conn.execute(
                "SELECT COUNT(*) FROM peminjaman WHERE status='dipinjam'").fetchone()[0],
        }
    finally:
        conn.close()


# =====================================================================
# 2. AUTENTIKASI DAN AKUN PETUGAS (hash PBKDF2)
# =====================================================================
ITERASI = 200_000
ROLE = ("admin", "petugas")


def hash_password(password, salt=None, iterasi=ITERASI):
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterasi)
    return f"pbkdf2_sha256${iterasi}${salt.hex()}${dk.hex()}"


def verifikasi_password(password, tersimpan):
    try:
        _, iterasi, salt, hash_hex = tersimpan.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 bytes.fromhex(salt), int(iterasi))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), hash_hex)


def buat_admin_default():
    conn = get_connection()
    try:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            with conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, is_active) "
                    "VALUES (?, ?, 'admin', 1)", ("admin", hash_password("admin123")))
    finally:
        conn.close()


def login(username, password):
    """Kembalikan dict user bila kredensial benar dan akun aktif, selain itu None."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, username, password_hash, role, is_active FROM users "
            "WHERE username = ?", (username.strip(),)).fetchone()
    finally:
        conn.close()
    if row is None or not row["is_active"]:
        return None
    if not verifikasi_password(password, row["password_hash"]):
        return None
    return {"id": row["id"], "username": row["username"], "role": row["role"]}


def daftar_akun():
    conn = get_connection()
    try:
        return conn.execute(
            "SELECT id, username, role, is_active FROM users ORDER BY id").fetchall()
    finally:
        conn.close()


def tambah_akun(username, password, role):
    username = username.strip()
    if not username or not password:
        raise ValueError("Username dan password wajib diisi.")
    if len(password) < 6:
        raise ValueError("Password minimal 6 karakter.")
    if role not in ROLE:
        raise ValueError("Role tidak valid.")
    conn = get_connection()
    try:
        with conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, is_active) VALUES (?,?,?,1)",
                (username, hash_password(password), role))
    except sqlite3.IntegrityError:
        raise ValueError("Username sudah dipakai.")
    finally:
        conn.close()


def _masih_ada_admin_lain(conn, id_user):
    return conn.execute(
        "SELECT COUNT(*) FROM users WHERE role='admin' AND is_active=1 AND id<>?",
        (id_user,)).fetchone()[0] > 0


def ubah_akun(id_user, role, password_baru=""):
    if role not in ROLE:
        raise ValueError("Role tidak valid.")
    if password_baru and len(password_baru) < 6:
        raise ValueError("Password baru minimal 6 karakter.")
    conn = get_connection()
    try:
        with conn:
            lama = conn.execute("SELECT role FROM users WHERE id=?", (id_user,)).fetchone()
            if lama is None:
                raise ValueError("Akun tidak ditemukan.")
            if lama["role"] == "admin" and role != "admin" and not _masih_ada_admin_lain(conn, id_user):
                raise ValueError("Harus tersisa minimal satu admin aktif.")
            conn.execute("UPDATE users SET role=? WHERE id=?", (role, id_user))
            if password_baru:
                conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                             (hash_password(password_baru), id_user))
    finally:
        conn.close()


def set_aktif_akun(id_user, aktif, id_yang_login):
    conn = get_connection()
    try:
        with conn:
            row = conn.execute("SELECT role FROM users WHERE id=?", (id_user,)).fetchone()
            if row is None:
                raise ValueError("Akun tidak ditemukan.")
            if not aktif:
                if id_user == id_yang_login:
                    raise ValueError("Anda tidak dapat menonaktifkan akun yang sedang dipakai.")
                if row["role"] == "admin" and not _masih_ada_admin_lain(conn, id_user):
                    raise ValueError("Harus tersisa minimal satu admin aktif.")
            conn.execute("UPDATE users SET is_active=? WHERE id=?", (1 if aktif else 0, id_user))
    finally:
        conn.close()


# =====================================================================
# 3. LOGIKA BUKU
# =====================================================================
def _validasi_buku(judul, penulis, stok):
    judul, penulis = judul.strip(), penulis.strip()
    if not judul or not penulis:
        raise ValueError("Judul dan penulis wajib diisi.")
    try:
        stok = int(stok)
    except (TypeError, ValueError):
        raise ValueError("Stok harus berupa bilangan bulat.")
    if stok < 0:
        raise ValueError("Stok tidak boleh negatif.")
    return judul, penulis, stok


def daftar_buku(cari=""):
    conn = get_connection()
    try:
        like = f"%{cari.strip()}%"
        return conn.execute(
            "SELECT id, judul, penulis, kategori, stok FROM buku "
            "WHERE judul LIKE ? OR penulis LIKE ? OR kategori LIKE ? ORDER BY id",
            (like, like, like)).fetchall()
    finally:
        conn.close()


def tambah_buku(judul, penulis, kategori, stok):
    judul, penulis, stok = _validasi_buku(judul, penulis, stok)
    conn = get_connection()
    try:
        with conn:
            conn.execute("INSERT INTO buku (judul, penulis, kategori, stok) VALUES (?,?,?,?)",
                         (judul, penulis, kategori.strip(), stok))
    finally:
        conn.close()


def ubah_buku(id_buku, judul, penulis, kategori, stok):
    judul, penulis, stok = _validasi_buku(judul, penulis, stok)
    conn = get_connection()
    try:
        with conn:
            conn.execute("UPDATE buku SET judul=?, penulis=?, kategori=?, stok=? WHERE id=?",
                         (judul, penulis, kategori.strip(), stok, id_buku))
    finally:
        conn.close()


def hapus_buku(id_buku):
    conn = get_connection()
    try:
        if conn.execute("SELECT COUNT(*) FROM peminjaman WHERE buku_id=?",
                        (id_buku,)).fetchone()[0]:
            raise ValueError("Buku tidak dapat dihapus karena sudah tercatat pada transaksi.")
        try:
            with conn:
                conn.execute("DELETE FROM buku WHERE id=?", (id_buku,))
        except sqlite3.IntegrityError:
            raise ValueError("Buku tidak dapat dihapus karena masih direferensikan.")
    finally:
        conn.close()


# =====================================================================
# 4. LOGIKA ANGGOTA
# =====================================================================
def daftar_anggota(cari=""):
    conn = get_connection()
    try:
        like = f"%{cari.strip()}%"
        return conn.execute(
            "SELECT id, nama, kontak FROM anggota WHERE nama LIKE ? OR kontak LIKE ? ORDER BY id",
            (like, like)).fetchall()
    finally:
        conn.close()


def tambah_anggota(nama, kontak):
    if not nama.strip():
        raise ValueError("Nama anggota wajib diisi.")
    conn = get_connection()
    try:
        with conn:
            conn.execute("INSERT INTO anggota (nama, kontak) VALUES (?,?)",
                         (nama.strip(), kontak.strip()))
    finally:
        conn.close()


def ubah_anggota(id_anggota, nama, kontak):
    if not nama.strip():
        raise ValueError("Nama anggota wajib diisi.")
    conn = get_connection()
    try:
        with conn:
            conn.execute("UPDATE anggota SET nama=?, kontak=? WHERE id=?",
                         (nama.strip(), kontak.strip(), id_anggota))
    finally:
        conn.close()


def hapus_anggota(id_anggota):
    conn = get_connection()
    try:
        if conn.execute("SELECT COUNT(*) FROM peminjaman WHERE anggota_id=?",
                        (id_anggota,)).fetchone()[0]:
            raise ValueError("Anggota tidak dapat dihapus karena memiliki riwayat transaksi.")
        try:
            with conn:
                conn.execute("DELETE FROM anggota WHERE id=?", (id_anggota,))
        except sqlite3.IntegrityError:
            raise ValueError("Anggota tidak dapat dihapus karena masih direferensikan.")
    finally:
        conn.close()


# =====================================================================
# 5. LOGIKA PEMINJAMAN DAN PENGEMBALIAN (dalam transaksi database)
# =====================================================================
def pinjam_buku(buku_id, anggota_id, lama_hari=7):
    if lama_hari < 1:
        raise ValueError("Lama peminjaman minimal 1 hari.")
    hari_ini = date.today()
    jatuh_tempo = hari_ini + timedelta(days=lama_hari)
    conn = get_connection()
    try:
        with conn:  # commit bila sukses, rollback bila ada error
            if not conn.execute("SELECT 1 FROM anggota WHERE id=?", (anggota_id,)).fetchone():
                raise ValueError("Anggota tidak ditemukan.")
            cur = conn.execute("UPDATE buku SET stok = stok - 1 WHERE id=? AND stok > 0",
                               (buku_id,))
            if cur.rowcount == 0:
                ada = conn.execute("SELECT 1 FROM buku WHERE id=?", (buku_id,)).fetchone()
                raise ValueError("Stok buku habis." if ada else "Buku tidak ditemukan.")
            conn.execute(
                "INSERT INTO peminjaman (buku_id, anggota_id, tanggal_pinjam, jatuh_tempo, status) "
                "VALUES (?,?,?,?, 'dipinjam')",
                (buku_id, anggota_id, hari_ini.isoformat(), jatuh_tempo.isoformat()))
    finally:
        conn.close()


def _ambil_aktif(conn, id_pinjam):
    row = conn.execute("SELECT buku_id, status FROM peminjaman WHERE id=?",
                       (id_pinjam,)).fetchone()
    if row is None:
        raise ValueError("Transaksi tidak ditemukan.")
    if row["status"] != "dipinjam":
        raise ValueError(f"Transaksi sudah berstatus '{row['status']}'. "
                         "Pengembalian/pembatalan ganda ditolak.")
    return row


def kembalikan_buku(id_pinjam):
    conn = get_connection()
    try:
        with conn:
            row = _ambil_aktif(conn, id_pinjam)
            conn.execute("UPDATE peminjaman SET status='kembali', tanggal_kembali=? WHERE id=?",
                         (date.today().isoformat(), id_pinjam))
            conn.execute("UPDATE buku SET stok = stok + 1 WHERE id=?", (row["buku_id"],))
    finally:
        conn.close()


def batalkan_transaksi(id_pinjam):
    """Pembatalan lewat perubahan status (riwayat tidak dihapus); stok dikembalikan."""
    conn = get_connection()
    try:
        with conn:
            row = _ambil_aktif(conn, id_pinjam)
            conn.execute("UPDATE peminjaman SET status='batal' WHERE id=?", (id_pinjam,))
            conn.execute("UPDATE buku SET stok = stok + 1 WHERE id=?", (row["buku_id"],))
    finally:
        conn.close()


def riwayat_peminjaman(hanya_aktif=False):
    conn = get_connection()
    try:
        sql = ("SELECT p.id, b.judul, a.nama, p.tanggal_pinjam, p.jatuh_tempo, "
               "p.tanggal_kembali, p.status FROM peminjaman p "
               "JOIN buku b ON b.id = p.buku_id JOIN anggota a ON a.id = p.anggota_id ")
        if hanya_aktif:
            sql += "WHERE p.status='dipinjam' "
        return conn.execute(sql + "ORDER BY p.id DESC").fetchall()
    finally:
        conn.close()


def opsi_buku():
    conn = get_connection()
    try:
        return [f"{r['id']} - {r['judul']} (stok {r['stok']})" for r in
                conn.execute("SELECT id, judul, stok FROM buku ORDER BY judul")]
    finally:
        conn.close()


def opsi_anggota():
    conn = get_connection()
    try:
        return [f"{r['id']} - {r['nama']}" for r in
                conn.execute("SELECT id, nama FROM anggota ORDER BY nama")]
    finally:
        conn.close()


# =====================================================================
# 6. ANTARMUKA TKINTER
# =====================================================================
def buat_tabel(parent, kolom, tinggi=12):
    """kolom: list of (key, judul, lebar, rata). Mengembalikan Treeview."""
    wadah = ttk.Frame(parent)
    wadah.pack(fill="both", expand=True)
    tree = ttk.Treeview(wadah, columns=[k[0] for k in kolom], show="headings", height=tinggi)
    for key, judul, lebar, rata in kolom:
        tree.heading(key, text=judul)
        tree.column(key, width=lebar, anchor=rata)
    sb = ttk.Scrollbar(wadah, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    tree.pack(side="left", fill="both", expand=True)
    sb.pack(side="left", fill="y")
    return tree


def baris_cari(parent, var, perintah):
    f = ttk.Frame(parent)
    f.pack(fill="x", pady=8)
    ttk.Label(f, text="Cari:").pack(side="left")
    ent = ttk.Entry(f, textvariable=var, width=35)
    ent.pack(side="left", padx=5)
    ent.bind("<Return>", lambda e: perintah())
    ttk.Button(f, text="Cari", command=perintah).pack(side="left")
    ttk.Button(f, text="Tampilkan semua",
               command=lambda: (var.set(""), perintah())).pack(side="left", padx=5)


class LoginFrame(ttk.Frame):
    def __init__(self, master, on_success):
        super().__init__(master, padding=30)
        self.on_success = on_success
        self.var_user = tk.StringVar()
        self.var_pass = tk.StringVar()

        box = ttk.LabelFrame(self, text="Login Petugas", padding=20)
        box.place(relx=0.5, rely=0.5, anchor="center")
        ttk.Label(box, text="SIMPERPUS", font=("Segoe UI", 18, "bold")).grid(
            row=0, column=0, columnspan=2, pady=(0, 15))
        ttk.Label(box, text="Username").grid(row=1, column=0, sticky="w", pady=4)
        ent_user = ttk.Entry(box, textvariable=self.var_user, width=28)
        ent_user.grid(row=1, column=1, pady=4)
        ttk.Label(box, text="Password").grid(row=2, column=0, sticky="w", pady=4)
        ent_pass = ttk.Entry(box, textvariable=self.var_pass, show="*", width=28)
        ent_pass.grid(row=2, column=1, pady=4)
        ttk.Button(box, text="Login", command=self.proses).grid(
            row=3, column=0, columnspan=2, pady=(15, 0), sticky="ew")
        ent_user.focus_set()
        ent_user.bind("<Return>", lambda e: ent_pass.focus_set())
        ent_pass.bind("<Return>", lambda e: self.proses())

    def proses(self):
        user = login(self.var_user.get(), self.var_pass.get())
        if user is None:
            messagebox.showerror("Login gagal", "Username/password salah atau akun nonaktif.")
            self.var_pass.set("")
            return
        self.on_success(user)


class DashboardFrame(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=20)
        self.vars = {k: tk.StringVar(value="0") for k in ("judul", "stok", "anggota", "aktif")}
        ttk.Label(self, text="Dashboard", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        kartu = ttk.Frame(self)
        kartu.pack(fill="x", pady=20)
        for i, (k, label) in enumerate([("judul", "Judul Buku"), ("stok", "Total Stok"),
                                        ("anggota", "Anggota"), ("aktif", "Transaksi Aktif")]):
            box = ttk.LabelFrame(kartu, text=label, padding=20)
            box.grid(row=0, column=i, padx=8, sticky="nsew")
            ttk.Label(box, textvariable=self.vars[k], font=("Segoe UI", 26, "bold")).pack()
            kartu.columnconfigure(i, weight=1)

    def refresh(self):
        for k, v in ringkasan().items():
            self.vars[k].set(str(v))


class BukuFrame(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=10)
        self.id_terpilih = None
        self.vars = {k: tk.StringVar() for k in ("judul", "penulis", "kategori", "stok")}
        self.var_cari = tk.StringVar()

        form = ttk.LabelFrame(self, text="Data Buku", padding=10)
        form.pack(fill="x")
        for i, (key, label) in enumerate([("judul", "Judul"), ("penulis", "Penulis"),
                                          ("kategori", "Kategori"), ("stok", "Stok")]):
            ttk.Label(form, text=label).grid(row=i // 2, column=(i % 2) * 2,
                                             sticky="w", padx=5, pady=4)
            ttk.Entry(form, textvariable=self.vars[key], width=32).grid(
                row=i // 2, column=(i % 2) * 2 + 1, padx=5, pady=4)
        tombol = ttk.Frame(form)
        tombol.grid(row=2, column=0, columnspan=4, pady=(8, 0), sticky="w")
        for teks, cmd in (("Tambah", self.tambah), ("Ubah", self.ubah),
                          ("Hapus", self.hapus), ("Bersihkan", self.bersihkan)):
            ttk.Button(tombol, text=teks, command=cmd).pack(side="left", padx=3)

        baris_cari(self, self.var_cari, self.refresh)
        self.tree = buat_tabel(self, [("id", "ID", 50, "center"), ("judul", "Judul", 280, "w"),
                                      ("penulis", "Penulis", 180, "w"),
                                      ("kategori", "Kategori", 120, "w"),
                                      ("stok", "Stok", 60, "center")])
        self.tree.bind("<<TreeviewSelect>>", self.pilih)
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for r in daftar_buku(self.var_cari.get()):
            self.tree.insert("", "end", values=(r["id"], r["judul"], r["penulis"],
                                                r["kategori"] or "", r["stok"]))

    def pilih(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        id_, judul, penulis, kategori, stok = self.tree.item(sel[0], "values")
        self.id_terpilih = int(id_)
        for k, v in zip(("judul", "penulis", "kategori", "stok"), (judul, penulis, kategori, stok)):
            self.vars[k].set(v)

    def bersihkan(self):
        self.id_terpilih = None
        for v in self.vars.values():
            v.set("")
        self.tree.selection_remove(self.tree.selection())

    def _data(self):
        return [self.vars[k].get() for k in ("judul", "penulis", "kategori", "stok")]

    def tambah(self):
        try:
            tambah_buku(*self._data())
        except ValueError as e:
            messagebox.showwarning("Validasi", str(e))
            return
        self.bersihkan()
        self.refresh()
        messagebox.showinfo("Berhasil", "Buku berhasil ditambahkan.")

    def ubah(self):
        if self.id_terpilih is None:
            messagebox.showwarning("Pilih data", "Pilih buku pada tabel terlebih dahulu.")
            return
        try:
            ubah_buku(self.id_terpilih, *self._data())
        except ValueError as e:
            messagebox.showwarning("Validasi", str(e))
            return
        self.refresh()
        messagebox.showinfo("Berhasil", "Data buku diperbarui.")

    def hapus(self):
        if self.id_terpilih is None:
            messagebox.showwarning("Pilih data", "Pilih buku pada tabel terlebih dahulu.")
            return
        if not messagebox.askyesno("Konfirmasi", "Hapus buku ini?"):
            return
        try:
            hapus_buku(self.id_terpilih)
        except ValueError as e:
            messagebox.showerror("Gagal menghapus", str(e))
            return
        self.bersihkan()
        self.refresh()


class AnggotaFrame(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=10)
        self.id_terpilih = None
        self.var_nama = tk.StringVar()
        self.var_kontak = tk.StringVar()
        self.var_cari = tk.StringVar()

        form = ttk.LabelFrame(self, text="Data Anggota", padding=10)
        form.pack(fill="x")
        ttk.Label(form, text="Nama").grid(row=0, column=0, sticky="w", padx=5, pady=4)
        ttk.Entry(form, textvariable=self.var_nama, width=32).grid(row=0, column=1, padx=5)
        ttk.Label(form, text="Kontak").grid(row=0, column=2, sticky="w", padx=5)
        ttk.Entry(form, textvariable=self.var_kontak, width=32).grid(row=0, column=3, padx=5)
        tombol = ttk.Frame(form)
        tombol.grid(row=1, column=0, columnspan=4, pady=(8, 0), sticky="w")
        for teks, cmd in (("Tambah", self.tambah), ("Ubah", self.ubah),
                          ("Hapus", self.hapus), ("Bersihkan", self.bersihkan)):
            ttk.Button(tombol, text=teks, command=cmd).pack(side="left", padx=3)

        baris_cari(self, self.var_cari, self.refresh)
        self.tree = buat_tabel(self, [("id", "ID", 50, "center"), ("nama", "Nama", 300, "w"),
                                      ("kontak", "Kontak", 250, "w")])
        self.tree.bind("<<TreeviewSelect>>", self.pilih)
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for r in daftar_anggota(self.var_cari.get()):
            self.tree.insert("", "end", values=(r["id"], r["nama"], r["kontak"] or ""))

    def pilih(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        id_, nama, kontak = self.tree.item(sel[0], "values")
        self.id_terpilih = int(id_)
        self.var_nama.set(nama)
        self.var_kontak.set(kontak)

    def bersihkan(self):
        self.id_terpilih = None
        self.var_nama.set("")
        self.var_kontak.set("")
        self.tree.selection_remove(self.tree.selection())

    def tambah(self):
        try:
            tambah_anggota(self.var_nama.get(), self.var_kontak.get())
        except ValueError as e:
            messagebox.showwarning("Validasi", str(e))
            return
        self.bersihkan()
        self.refresh()
        messagebox.showinfo("Berhasil", "Anggota berhasil didaftarkan.")

    def ubah(self):
        if self.id_terpilih is None:
            messagebox.showwarning("Pilih data", "Pilih anggota pada tabel terlebih dahulu.")
            return
        try:
            ubah_anggota(self.id_terpilih, self.var_nama.get(), self.var_kontak.get())
        except ValueError as e:
            messagebox.showwarning("Validasi", str(e))
            return
        self.refresh()
        messagebox.showinfo("Berhasil", "Data anggota diperbarui.")

    def hapus(self):
        if self.id_terpilih is None:
            messagebox.showwarning("Pilih data", "Pilih anggota pada tabel terlebih dahulu.")
            return
        if not messagebox.askyesno("Konfirmasi", "Hapus anggota ini?"):
            return
        try:
            hapus_anggota(self.id_terpilih)
        except ValueError as e:
            messagebox.showerror("Gagal menghapus", str(e))
            return
        self.bersihkan()
        self.refresh()


class PeminjamanFrame(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=10)
        self.var_anggota = tk.StringVar()
        self.var_buku = tk.StringVar()
        self.var_lama = tk.IntVar(value=7)
        self.var_aktif = tk.BooleanVar(value=False)

        form = ttk.LabelFrame(self, text="Transaksi Peminjaman", padding=10)
        form.pack(fill="x")
        ttk.Label(form, text="Anggota").grid(row=0, column=0, sticky="w", padx=5, pady=4)
        self.cb_anggota = ttk.Combobox(form, textvariable=self.var_anggota, width=38,
                                       state="readonly")
        self.cb_anggota.grid(row=0, column=1, padx=5)
        ttk.Label(form, text="Buku").grid(row=1, column=0, sticky="w", padx=5, pady=4)
        self.cb_buku = ttk.Combobox(form, textvariable=self.var_buku, width=38, state="readonly")
        self.cb_buku.grid(row=1, column=1, padx=5)
        ttk.Label(form, text="Lama (hari)").grid(row=0, column=2, sticky="w", padx=15)
        ttk.Spinbox(form, from_=1, to=60, textvariable=self.var_lama, width=6).grid(
            row=0, column=3, sticky="w")
        tombol = ttk.Frame(form)
        tombol.grid(row=2, column=0, columnspan=4, pady=(8, 0), sticky="w")
        for teks, cmd in (("Pinjam", self.pinjam), ("Kembalikan", self.kembali),
                          ("Batalkan", self.batal)):
            ttk.Button(tombol, text=teks, command=cmd).pack(side="left", padx=3)

        ttk.Checkbutton(self, text="Tampilkan hanya yang masih dipinjam",
                        variable=self.var_aktif, command=self.refresh_tabel).pack(
            anchor="w", pady=8)
        self.tree = buat_tabel(self, [
            ("id", "ID", 45, "center"), ("judul", "Buku", 220, "w"), ("anggota", "Anggota", 150, "w"),
            ("pinjam", "Tgl Pinjam", 90, "center"), ("tempo", "Jatuh Tempo", 90, "center"),
            ("kembali", "Tgl Kembali", 90, "center"), ("status", "Status", 75, "center")])
        self.tree.tag_configure("terlambat", foreground="red")
        self.refresh()

    def refresh(self):
        self.cb_anggota["values"] = opsi_anggota()
        self.cb_buku["values"] = opsi_buku()
        self.var_anggota.set("")
        self.var_buku.set("")
        self.refresh_tabel()

    def refresh_tabel(self):
        self.tree.delete(*self.tree.get_children())
        hari_ini = date.today().isoformat()
        for r in riwayat_peminjaman(self.var_aktif.get()):
            telat = r["status"] == "dipinjam" and r["jatuh_tempo"] < hari_ini
            self.tree.insert("", "end", tags=("terlambat",) if telat else (),
                             values=(r["id"], r["judul"], r["nama"], r["tanggal_pinjam"],
                                     r["jatuh_tempo"], r["tanggal_kembali"] or "-", r["status"]))

    def _id_terpilih(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showwarning("Pilih data", "Pilih transaksi pada tabel terlebih dahulu.")
            return None
        return int(self.tree.item(sel[0], "values")[0])

    def pinjam(self):
        if not self.var_anggota.get() or not self.var_buku.get():
            messagebox.showwarning("Validasi", "Pilih anggota dan buku terlebih dahulu.")
            return
        try:
            pinjam_buku(int(self.var_buku.get().split(" - ")[0]),
                        int(self.var_anggota.get().split(" - ")[0]), int(self.var_lama.get()))
        except (ValueError, tk.TclError) as e:
            messagebox.showerror("Peminjaman ditolak", str(e))
            return
        self.refresh()
        messagebox.showinfo("Berhasil", "Peminjaman tercatat.")

    def kembali(self):
        id_ = self._id_terpilih()
        if id_ is None:
            return
        try:
            kembalikan_buku(id_)
        except ValueError as e:
            messagebox.showerror("Pengembalian ditolak", str(e))
            return
        self.refresh()
        messagebox.showinfo("Berhasil", "Buku dikembalikan, stok bertambah.")

    def batal(self):
        id_ = self._id_terpilih()
        if id_ is None:
            return
        if not messagebox.askyesno("Konfirmasi", "Batalkan transaksi ini?"):
            return
        try:
            batalkan_transaksi(id_)
        except ValueError as e:
            messagebox.showerror("Pembatalan ditolak", str(e))
            return
        self.refresh()


class AkunFrame(ttk.Frame):
    """Administrasi akun petugas (hanya tampil untuk role admin)."""

    def __init__(self, master, id_login):
        super().__init__(master, padding=10)
        self.id_login = id_login
        self.id_terpilih = None
        self.var_user = tk.StringVar()
        self.var_pass = tk.StringVar()
        self.var_role = tk.StringVar(value="petugas")

        form = ttk.LabelFrame(self, text="Akun Petugas", padding=10)
        form.pack(fill="x")
        ttk.Label(form, text="Username").grid(row=0, column=0, sticky="w", padx=5, pady=4)
        self.ent_user = ttk.Entry(form, textvariable=self.var_user, width=26)
        self.ent_user.grid(row=0, column=1, padx=5)
        ttk.Label(form, text="Password").grid(row=0, column=2, sticky="w", padx=5)
        ttk.Entry(form, textvariable=self.var_pass, show="*", width=26).grid(row=0, column=3, padx=5)
        ttk.Label(form, text="Role").grid(row=1, column=0, sticky="w", padx=5, pady=4)
        ttk.Combobox(form, textvariable=self.var_role, values=ROLE, state="readonly",
                     width=23).grid(row=1, column=1, padx=5)
        ttk.Label(form, text="(Saat ubah: kosongkan password bila tidak diganti)",
                  foreground="gray").grid(row=1, column=2, columnspan=2, sticky="w", padx=5)
        tombol = ttk.Frame(form)
        tombol.grid(row=2, column=0, columnspan=4, pady=(8, 0), sticky="w")
        for teks, cmd in (("Tambah akun", self.tambah), ("Ubah akun", self.ubah),
                          ("Nonaktifkan", lambda: self.set_aktif(False)),
                          ("Aktifkan", lambda: self.set_aktif(True)),
                          ("Bersihkan", self.bersihkan)):
            ttk.Button(tombol, text=teks, command=cmd).pack(side="left", padx=3)

        ttk.Label(self, text="").pack()
        self.tree = buat_tabel(self, [("id", "ID", 50, "center"), ("username", "Username", 250, "w"),
                                      ("role", "Role", 120, "center"),
                                      ("status", "Status", 100, "center")])
        self.tree.tag_configure("nonaktif", foreground="gray")
        self.tree.bind("<<TreeviewSelect>>", self.pilih)
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for r in daftar_akun():
            self.tree.insert("", "end", tags=() if r["is_active"] else ("nonaktif",),
                             values=(r["id"], r["username"], r["role"],
                                     "aktif" if r["is_active"] else "nonaktif"))

    def pilih(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        id_, username, role, _ = self.tree.item(sel[0], "values")
        self.id_terpilih = int(id_)
        self.var_user.set(username)
        self.var_role.set(role)
        self.var_pass.set("")

    def bersihkan(self):
        self.id_terpilih = None
        self.var_user.set("")
        self.var_pass.set("")
        self.var_role.set("petugas")
        self.tree.selection_remove(self.tree.selection())

    def tambah(self):
        try:
            tambah_akun(self.var_user.get(), self.var_pass.get(), self.var_role.get())
        except ValueError as e:
            messagebox.showwarning("Validasi", str(e))
            return
        self.bersihkan()
        self.refresh()
        messagebox.showinfo("Berhasil", "Akun berhasil ditambahkan.")

    def _butuh_pilihan(self):
        if self.id_terpilih is None:
            messagebox.showwarning("Pilih data", "Pilih akun pada tabel terlebih dahulu.")
            return False
        return True

    def ubah(self):
        if not self._butuh_pilihan():
            return
        try:
            ubah_akun(self.id_terpilih, self.var_role.get(), self.var_pass.get())
        except ValueError as e:
            messagebox.showwarning("Validasi", str(e))
            return
        self.var_pass.set("")
        self.refresh()
        messagebox.showinfo("Berhasil", "Akun diperbarui.")

    def set_aktif(self, aktif):
        if not self._butuh_pilihan():
            return
        try:
            set_aktif_akun(self.id_terpilih, aktif, self.id_login)
        except ValueError as e:
            messagebox.showerror("Ditolak", str(e))
            return
        self.refresh()


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SIMPERPUS - Sistem Informasi Manajemen Perpustakaan")
        self.geometry("920x620")
        self.minsize(840, 560)
        self.konten = None
        self.tampilkan_login()

    def _ganti(self, frame):
        if self.konten is not None:
            self.konten.destroy()
        self.konten = frame
        self.konten.pack(fill="both", expand=True)

    def tampilkan_login(self):
        self._ganti(LoginFrame(self, self.sukses_login))

    def sukses_login(self, user):
        wadah = ttk.Frame(self)
        bar = ttk.Frame(wadah, padding=(10, 6))
        bar.pack(fill="x")
        ttk.Label(bar, text=f"Login sebagai: {user['username']} ({user['role']})").pack(side="left")
        ttk.Button(bar, text="Logout", command=self.tampilkan_login).pack(side="right")

        self.tab = ttk.Notebook(wadah)
        self.tab.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.halaman = [("Dashboard", DashboardFrame(self.tab)),
                        ("Buku", BukuFrame(self.tab)),
                        ("Anggota", AnggotaFrame(self.tab)),
                        ("Peminjaman", PeminjamanFrame(self.tab))]
        if user["role"] == "admin":
            self.halaman.append(("Akun Petugas", AkunFrame(self.tab, user["id"])))
        for nama, frame in self.halaman:
            self.tab.add(frame, text=nama)
        self.tab.bind("<<NotebookTabChanged>>",
                      lambda e: self.halaman[self.tab.index("current")][1].refresh())
        self.halaman[0][1].refresh()
        self._ganti(wadah)


if __name__ == "__main__":
    init_db()
    App().mainloop()
