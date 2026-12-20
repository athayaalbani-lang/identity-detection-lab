# Triase login dan evaluasi deteksi

## Kasus `s01`

| Waktu UTC, 4 Juni 2026 | ID | Observasi |
| --- | --- | --- |
| 16.00 | `f01` | Login Ayu gagal dari `198.51.100.20` |
| 16.03–16.05 | `f02`–`f04` | Tiga akun lain gagal dari IP yang sama |
| 16.15 | `s01` | Login Ayu berhasil dari IP tersebut dengan perangkat baru |

Alert memperoleh **85 poin**. Empat akun gagal dalam jendela 15 menit dan salah satu akun kemudian berhasil. Riwayat Ayu hanya memperlihatkan login pada pukul 02 atau 03 UTC dari perangkat `ayu-laptop`.

Untuk triase di lingkungan yang punya telemetri tambahan, periksa apakah IP merupakan egress bersama, cocokkan perangkat dengan inventaris, lalu tinjau aktivitas sesi setelah autentikasi. Dengan log fixture ini, kesimpulan analis terbatas pada login yang layak diinvestigasi. Label positif adalah bagian dari skenario sintetis.

## Hasil replay

| Threshold | TP | FP | TN | FN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 60 | 2 | 0 | 5 | 2 | 100% | 50% |
| 40 | 3 | 2 | 3 | 1 | 60% | 75% |

- `s03` memodelkan beberapa karyawan dari IP kantor bersama yang gagal login dalam waktu berdekatan. Sinyal korelasi memberi 40 poin dan menghasilkan false positive pada threshold 40.
- `s04` memodelkan penggantian perangkat yang sah di luar jam biasa. Sinyal baseline memberi 45 poin dan menghasilkan false positive pada threshold 40.
- `s05` memodelkan penyalahgunaan akun dari perangkat dan jam yang baru tanpa rangkaian kegagalan yang terlihat. Skor 45 lolos pada threshold 40 dan terlewat pada threshold 60.
- `s06` memodelkan penyalahgunaan yang terlihat menggunakan perangkat dan jam yang sudah dikenal. Skor nol pada kedua threshold.

Angka ini berasal dari sembilan login berlabel yang sengaja dirancang untuk menguji perilaku detektor. Bobot, ambang, dan hasilnya khusus untuk lab. Korelasi berbasis IP sensitif terhadap IP bersama dan hanya melihat kegagalan dari satu IP pada satu jendela. Baseline statis yang pendek sensitif terhadap perubahan jadwal dan perangkat. Replay dimulai dengan jendela kegagalan kosong, sehingga studi berbasis ekspor nyata perlu menyertakan event pemanasan dari awal jendela.
