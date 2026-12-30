# Bug Bounty Submission Dashboard

Dashboard web statis untuk mencatat submission bug bounty:

- Total submission
- Daftar project (per project: total + rincian status)
- Jumlah **Pending**, **Approved**, **Duplicate**, **Rejected**
- Filter status / project / kata kunci, ubah status langsung dari tabel
- Export / Import JSON

## Dipakai di GitHub Pages

Buka: `https://<username>.github.io/bb-dashboard/`

### Login / password

Data disimpan **terenkripsi di browser** (`localStorage`) dengan password yang kamu buat pada saat pertama kali membuka halaman:

- Password → kunci AES-256-GCM via PBKDF2-SHA256 (210.000 iterasi, salt acak)
- Tidak ada server dan tidak ada data yang dikirim ke mana pun
- Klik **🔒 Kunci** untuk mengunci lagi; data tetap terenkripsi sampai password dimasukkan
- Lupa password = data tidak bisa dibuka (hapus semua data lewat tombol reset di layar kunci)

Catatan: ini proteksi data di browser kamu sendiri. Antar perangkat/browser data tidak otomatis sinkron — pakai **Export JSON** / **Import JSON** untuk memindahkan.

## Development lokal

Buka `index.html` lewat server statis (bukan `file://`), misalnya:

```bash
python -m http.server 8789
# buka http://127.0.0.1:8789/
```

WebCrypto (`crypto.subtle`) butuh konteks aman: HTTPS atau localhost/127.0.0.1.

## Format JSON (Export / Import)

```json
{
  "exported_at": "2026-12-30T07:00:00Z",
  "submissions": [
    {
      "id": "a1b2c3d4e5f6",
      "project": "Acme",
      "title": "IDOR on /api/orders",
      "status": "pending",
      "severity": "medium",
      "submitted_at": "2026-12-22",
      "url": "https://example.com/security",
      "notes": "",
      "bounty": null
    }
  ]
}
```

`status`: `pending` | `approved` | `duplicate` | `rejected`
`severity`: `critical` | `high` | `medium` | `low` | `info`

Import bersifat upsert berdasarkan `id` (import ulang file yang sama tidak menggandakan data).
