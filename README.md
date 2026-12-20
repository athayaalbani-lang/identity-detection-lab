# Identity Detection Lab

Proyek portofolio *Detection Engineering* untuk memprioritaskan login berhasil yang perlu ditinjau analis SOC. Pipeline memutar ulang log autentikasi sintetis, mengorelasikan kegagalan lintas akun, dan menyertakan ID kejadian yang mendukung setiap alert.

## Jalankan demo

Buka PowerShell di folder repo. Gunakan Python 3.11 atau lebih baru. Semua modul berasal dari pustaka standar Python.

```powershell
python detect.py fixtures/baseline.csv fixtures/replay.csv --labels fixtures/labels.json
python detect.py fixtures/baseline.csv fixtures/replay.csv --labels fixtures/labels.json --compare-thresholds 40 65 85
python -m unittest -v
```

Tabel alert diurutkan dari skor tertinggi dan menampilkan bobot setiap sinyal serta ID bukti dari `fixtures/replay.csv`. `--threshold` menetapkan ambang untuk tabel alert, dengan nilai bawaan 60. `--labels` mengaktifkan evaluasi dan menampilkan ID alert palsu serta kasus terlewat pada ambang tersebut.

`--compare-thresholds` menambahkan hasil evaluasi dari beberapa ambang ke tabel ringkasan dengan memakai skor dari satu replay. Bandingkan **precision** (proporsi alert yang tepat), **recall** (proporsi kasus positif yang tertangkap), **F1** (gabungan precision dan recall), dan **Alert/1000** (jumlah alert per 1.000 login berhasil). `N/A` muncul saat pembagi untuk metrik tersebut nol. Seluruh angka demo berasal dari sembilan login berlabel sintetis.

Gunakan `--format json` untuk memproses hasil di PowerShell atau mengambil rincian semua login berhasil, termasuk yang skornya di bawah ambang.

```powershell
$hasil = python detect.py fixtures/baseline.csv fixtures/replay.csv --labels fixtures/labels.json --format json | ConvertFrom-Json
$hasil.evaluation.outcomes
```

## Desain deteksi

1. **Normalisasi.** Waktu dikonversi ke UTC. Event diurutkan, duplikat identik dihapus, dan penggunaan satu ID untuk dua event berbeda ditolak.
2. **Baseline per pengguna.** Bentuk profil perangkat dan jam UTC dari minimal tiga login berhasil pada periode historis. Seluruh periode historis harus berakhir sebelum replay dimulai.
3. **Korelasi.** Untuk setiap login berhasil, ambil login gagal dari IP yang sama dalam 15 menit sebelumnya. Sinyal muncul jika ada minimal empat akun yang sempat gagal, termasuk akun yang kemudian berhasil, dan setiap akun gagal maksimal dua kali. Event dengan timestamp sama diperlakukan sebagai satu batch karena urutannya tidak diketahui.
4. **Prioritas alert.** Beri 40 poin untuk korelasi kegagalan lintas akun, 25 untuk perangkat baru, dan 20 untuk jam UTC yang belum terlihat. Threshold awal 60. Skor adalah penjumlahan bobot yang ditetapkan untuk lab.

```mermaid
flowchart LR
    H[Log historis] --> B[Baseline per pengguna]
    R[Log replay] --> W[Jendela 15 menit per IP]
    B --> S[Skor per login berhasil]
    W --> S
    S --> A[Alert dan ID bukti]
    S --> E[Evaluasi dengan label]
```

## Isi repo

| File | Isi |
| --- | --- |
| `detect.py` | Pemrosesan CSV, baseline, korelasi, skor, dan evaluasi |
| `fixtures/baseline.csv` | Riwayat sintetis untuk membangun baseline |
| `fixtures/replay.csv` | Kasus login normal, penyalahgunaan akun, dan kondisi batas |
| `fixtures/labels.json` | Label buatan untuk sembilan login berhasil |
| `test_detect.py` | Pengujian replay, evaluasi, tabel terminal, dan JSON |
| `investigation.md` | Timeline satu alert, analisis kesalahan, dan batasan desain |

Kontrak CSV memakai `id,timestamp,user,ip,outcome,device`. Timestamp harus memiliki zona waktu, `outcome` berisi `success` atau `failure`, dan kolom `device` boleh kosong. Semua akun, perangkat, dan kejadian di fixture dibuat untuk lab. Label dibaca setelah skor dihitung.

## Pengembangan ke level advanced

- Tambahkan adapter untuk ekspor log autentikasi dari satu sumber yang kamu gunakan di lab. Tunjukkan pemetaan field, penanganan nilai kosong, dan pengujian parser dengan fixture yang sudah disamarkan.
- Tambahkan dataset evaluasi terpisah dari dataset yang dipakai memilih threshold. Masukkan skenario IP bersama, pergantian perangkat, profil baru, dan periode kerja bergilir. Laporkan precision, recall, dan volume alert per 1.000 login di dataset evaluasi.
- Jika memindahkannya ke SIEM, replay fixture yang sama dan bandingkan ID alert serta bukti antara Python dan SIEM. Dokumentasikan selisih semantik jendela waktu dan cara query menangani event terlambat.
