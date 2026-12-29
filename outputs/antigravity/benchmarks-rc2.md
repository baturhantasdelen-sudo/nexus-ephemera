# Nexus Ephemera v0.3.0-rc.2 — Performans Ölçümü ve Eşzamanlılık Kararı

- **Ölçülen commit SHA:** `d6c1ca5ff1a7951470e77913df983b2ed4ed5b7b` (`d6c1ca5`)
- **Dal:** `chore/audit-remediation-v0.3.0-rc.2`
- **Tarih (UTC):** `2026-12-29T16:38:02Z`
- **Ortam:** Microsoft Windows NT `10.0.26300.0`, 12 CPU çekirdeği
- **Toolchain:** `rustc 1.98.1 (48a229cea 2026-09-01)`, `cargo 1.98.1 (797e8a9bc 2026-08-05)`, Docker `29.6.1`
- **Çalıştırılan komutlar:**
  - `cargo bench --locked --bench lifecycle_bench`
  - `cargo bench --locked --bench ipc_e2e_bench`
- **Ham kanıt dosyası:** [phase-2-ci-and-redis.log](phase-2-ci-and-redis.log)
- **Not:** Ölçümler yerel Windows named pipe ve sentetik mock sağlayıcı ile alınmıştır. Gerçek ağ/TLS, Redis AOF fsync ve Linux/macOS scheduler gecikmeleri üretim hedefinde ayrıca ölçülmelidir.

---

## 1. Mikro Benchmark (`lifecycle_bench`)

`samples = 64`, warmup = `8`.

| İşlem | p95 (µs) | p99 (µs) |
| --- | ---: | ---: |
| `locked_alloc` (`EphemeralBuffer::from_bytes`) | 13 | 60 |
| `seal_open` (AEAD in-place) | 107 | 327 |
| `agent_execute` (in-process broker) | 23 | 47 |

Kilitli bellek tahsisi ve broker çekirdek yürütmesi mikro-saniye mertebesindedir; uçtan uca darboğaz burada değildir.

---

## 2. Uçtan Uca IPC + Seri Daemon Ölçümü (`ipc_e2e_bench`)

### 2.1 In-Process Mock Baseline (IPC ve daemon olmadan)

| Senaryo | ok | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | Throughput (req/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline_0ms_n60` | 60 | <0.01 | <0.01 | <0.01 | <0.01 | <0.01 | >1,000,000* |
| `baseline_10ms_n40` | 40 | 10.20 | 10.43 | 10.69 | 10.72 | 10.72 | 95.63 |
| `baseline_50ms_n20` | 20 | 50.15 | 50.38 | 50.68 | 50.73 | 50.73 | 19.83 |

\* `baseline_0ms_n60` toplam `0.01 ms` duvar süresinde tamamlandı (`11111111.11 req/s` raporlanan anlık oran, `Instant` ölçüm tabanında gürültü içerir).

### 2.2 Seri `BrokerDaemon::serve_one()` (0 ms Mock Sağlayıcı)

| Senaryo | ok | rate_limited | err | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | Wall (ms) | Throughput (req/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ipc_0ms_c1_n50` | 50 | 0 | 0 | 9.31 | 16.16 | 18.54 | 19.16 | 19.16 | 816.44 | **61.24** |
| `ipc_0ms_c1_burst100` | 100 | 0 | 0 | 6.71 | 16.45 | 18.49 | 20.76 | 20.99 | 1631.08 | **61.31** |

**Önemli bulgu (Windows timer kuantizasyonu + polling):**
`src/ipc.rs` içindeki `provider_call` döngüsü worker thread yanıtını `tokio::time::sleep(Duration::from_millis(5)).await` ile yoklamaktadır. Varsayılan Windows timer çözünürlüğünde (~15.6 ms) bu 5 ms'lik uyku yaklaşık **16 ms** olarak gerçekleşmektedir. Bu nedenle **0 ms** mock sağlayıcıda bile tek bağlantı gecikmesi **16.16 ms**, tavan throughput ise **~61.3 req/s** olmuştur. Bu aynı zamanda `PRINCIPAL_ACCEPTS_PER_SEC = 64` sınırının tek seri daemon ile 0 ms mock'ta dahi doldurulamadığını (`61.31 < 64`) göstermektedir.

### 2.3 Seri `BrokerDaemon::serve_one()` — 10 ms Mock Sağlayıcı (`N = 40` istek)

| Concurrency (`C`) | ok | rate_limited | err | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | Wall (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 40 | 0 | 0 | 16.18 | 18.69 | 20.45 | 20.45 | 664.81 | **60.17** |
| 4 | 40 | 0 | 0 | 34.19 | 203.72 | 486.86 | 486.86 | 700.64 | 57.09 |
| 8 | 40 | 0 | 0 | 33.81 | 483.34 | 634.21 | 634.21 | 683.56 | 58.52 |
| 16 | 40 | 0 | 0 | 50.37 | 650.91 | 749.83 | 749.83 | 750.05 | 53.33 |
| 32 | 40 | 0 | 0 | 318.14 | 684.75 | 749.71 | 749.71 | 750.08 | 53.33 |
| 40 | 40 | 0 | 0 | **383.72** | 697.82 | **762.24** | 762.24 | 762.50 | 52.46 |

### 2.4 Seri `BrokerDaemon::serve_one()` — 50 ms Mock Sağlayıcı (`N = 40` istek)

| Concurrency (`C`) | ok | rate_limited | err | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | Wall (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 40 | 0 | 0 | 64.70 | 68.70 | 69.29 | 69.29 | 2528.76 | **15.82** |
| 4 | 40 | 0 | 0 | 198.65 | 547.15 | 762.88 | 762.88 | 2476.08 | 16.15 |
| 8 | 40 | 0 | 0 | 129.89 | 1666.63 | 2189.42 | 2189.42 | 2438.64 | 16.40 |
| 16 | 40 | 0 | 0 | 713.29 | 2015.02 | 2390.69 | 2390.69 | 2565.10 | 15.59 |
| 32 | 40 | 0 | 0 | 1176.62 | 2338.63 | 2452.58 | 2452.58 | 2453.36 | 16.30 |
| 40 | 40 | 0 | 0 | **1231.42** | 2369.05 | **2486.54** | 2486.54 | 2486.80 | 16.08 |

---

## 3. `WorkerGate` (`WORKER_CAP = 32`) Doyma Ölçümü

| Test | ok | unexpected_admit | min (µs) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) | Wall (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `worker_gate_acquire_32` | 32 | 0 | 0 | 0 | 0 | 0 | 0 | 0.01 |
| `worker_gate_shed_overflow_1000` (33rd..1032nd) | 1000 | 0 | 0 | 0 | 0 | 0 | 180 | 0.33 |

- 32. slot kabul edilir, 33. ve sonraki 1.000 taşma isteğinin tamamı deterministik olarak `IpcError::RateLimited` ile reddedilir (`0` beklenmeyen kabul).
- Tüm permit'ler serbest bırakıldığında `occupied() == 0` doğrulanır ve yeni permit tekrar alınır.
- **Mimari uyumsuzluk:** `WorkerGate`'in 32 slotluk kapasitesi mevcut seri `serve_one()` döngüsü nedeniyle tek daemon örneğinde **hiçbir zaman 1'in üzerine çıkmaz**.

---

## 4. Mimari Karar: Eşzamanlı Yürütme (Concurrency) Gerekli mi?

**Kısa Karar:** **Tasarım ortağı pilotu (v0.3.0-rc.2) için daemon içi eşzamanlı yürütme ŞİMDİ uygulanmamalıdır; yatay çoklu-daemon + paylaşılan Redis modeli tercih edilmelidir. Ancak düşük maliyetli iki hedef iyileştirme pilot sonrası yol haritasına alınmalıdır.**

### Gerekçe (Ölçüme Dayalı)
1. **Tek tenant / tek ajan pilotunda seri kapasite yeterlidir:** 50 ms'lik bir sağlayıcı çağrısında tek daemon **~16 req/s**, 200 ms gerçek GitHub API gecikmesinde **~4.5–5 req/s** sürekli akış verir. Tek destek ajanının 2 haftalık sandbox pilotunda kuyruk doyma noktası aşılmaz.
2. **Doyma davranışı öngörülebilirdir:** Seri daemon throughput'u `≈ 1 / (L_provider + L_poll)` seviyesinde sabitlenir; `C > 1` eşzamanlı istemci geldiğinde p99 gecikmesi doğrusal olarak şişer (`50 ms` mock'ta `C=1 → 69 ms`, `C=40 → 2,487 ms`, ~36×).
3. **Kısa vadeli en yüksek kaldıraçlı iyileştirme concurrency değil, `tokio::sync::oneshot`:** Mevcut `5 ms` `try_recv()` polling döngüsü Windows'ta her çağrıya ~16 ms kuantize gecikme ekliyor (`0 ms` mock'ta `16.16 ms`). Worker thread'den `oneshot` kanalıyla anlık bildirim kullanmak, eşzamanlılık riski eklemeden tekil gecikmeyi ve CPU uyanmalarını düşürür.
4. **Ne zaman daemon içi bounded concurrency (en fazla `WORKER_CAP = 32`) gerekir?**
   - Aynı daemon'da sürdürülen yük `> 0.7 × (1 / L_provider)` req/s değerini düzenli olarak aştığında ve p99 kuyruk gecikmesi SLO'yu bozduğunda, **ve**
   - Yatay çoklu-daemon replikasyonu (her replika kendi `FileCheckpointSink` akışı + paylaşılan Redis namespace) operasyonel olarak yetersiz kaldığında.
5. **Daemon içi eşzamanlılık açılmadan önce zorunlu değişmezler (invariants):**
   - `BrokerDaemon` üzerindeki tekil `Option<T>` transport sahipliği yerine thread-safe havuz veya `Clone` HTTP client sınırı.
   - `AuditLedger` + `CheckpointSink` üzerinde sıralı, bozulmayan monotonic commit serileştirmesi (mevcut `try_lock` -> `RateLimited` yerine bounded kuyruk veya per-worker stream).
   - `WorkerGate` (`32` slot) ile bağlantı kabul havuzunun ve `PRINCIPAL_ACCEPTS_PER_SEC` bütçesinin eşlenmesi.
   - Apoptosis / `SIGTERM` drain sırasında tüm uçuş halindeki worker permit'lerinin eksiksiz beklenmesinin regresyon testleriyle kanıtlanması.
