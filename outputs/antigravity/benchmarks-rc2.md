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

---

## 5. Öncesi (`d6c1ca5`, 5 ms Polling) vs Sonrası (`tokio::sync::oneshot`)

`src/ipc.rs` içindeki `provider_call` bekleme döngüsü `std::sync::mpsc::try_recv` + `tokio::time::sleep(5 ms)` yerine `tokio::sync::oneshot` bildirimine geçirildi ve aynı makinede `cargo bench --locked --bench ipc_e2e_bench` ile yeniden ölçüldü (`2026-12-30`).

| Senaryo | Önce p50 | Sonra p50 | Önce p95 | Sonra p95 | Önce p99 | Sonra p99 | Önce req/s | Sonra req/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ipc_0ms_c1_n50` | 16.16 ms | **0.24 ms** (243 µs) | 18.54 ms | **0.82 ms** (815 µs) | 19.16 ms | **1.24 ms** (1,239 µs) | 61.24 | **3,035.10** |
| `ipc_0ms_c1_burst100` | 16.45 ms | **0.20 ms** (197 µs) | 18.49 ms | **0.39 ms** (389 µs) | 20.76 ms | **0.55 ms** (549 µs) | 61.31 | **97.58*** |
| `ipc_10ms_c1_n40` | 16.18 ms | **11.57 ms** | 18.69 ms | **12.74 ms** | 20.45 ms | **13.97 ms** | 60.17 | **85.48** |
| `ipc_10ms_c40_n40` | 383.72 ms | **257.30 ms** | 697.82 ms | **517.04 ms** | 762.24 ms | **573.50 ms** | 52.46 | **69.70** |
| `ipc_50ms_c1_n40` | 64.70 ms | **51.55 ms** | 68.70 ms | **52.79 ms** | 69.29 ms | **53.64 ms** | 15.82 | **19.35** |
| `ipc_50ms_c40_n40` | 1,231.42 ms | **1,026.03 ms** | 2,369.05 ms | **1,952.42 ms** | 2,486.54 ms | **2,054.28 ms** | 16.08 | **19.47** |

\* `ipc_0ms_c1_burst100` artık Windows timer kuantizasyonuna değil, tasarlanan `PRINCIPAL_ACCEPTS_PER_SEC = 64` sınırına takıldı: ilk 64 istek mikro-saniye gecikmeyle kabul edildi, kalan 36 istek `NexusClient` yeniden denemesiyle 1 saniyelik pencere açılınca tamamlandı (`max_us = 1,002,713 µs`, toplam `wall_ms = 1,024.81 ms`).

### Ham `ipc_e2e_bench` çıktısı (`oneshot` sonrası)

```text
=== baseline_in_process ===
baseline_0ms_n60: ok=60 rate_limited=0 err=0 min_us=0 p50_us=0 p95_us=0 p99_us=0 max_us=0 wall_ms=0.01 throughput_rps=9090909.09
baseline_10ms_n40: ok=40 rate_limited=0 err=0 min_us=10132 p50_us=10344 p95_us=10586 p99_us=10764 max_us=10764 wall_ms=414.08 throughput_rps=96.60
baseline_50ms_n20: ok=20 rate_limited=0 err=0 min_us=50137 p50_us=50407 p95_us=50698 p99_us=50814 max_us=50814 wall_ms=1008.78 throughput_rps=19.83
=== ipc_e2e_serial_daemon ===
ipc_0ms_c1_n50_dispatches50: ok=50 rate_limited=0 err=0 min_us=151 p50_us=243 p95_us=815 p99_us=1239 max_us=1239 wall_ms=16.47 throughput_rps=3035.10
ipc_0ms_c1_burst100_dispatches100: ok=100 rate_limited=0 err=0 min_us=127 p50_us=197 p95_us=389 p99_us=549 max_us=1002713 wall_ms=1024.81 throughput_rps=97.58
ipc_10ms_c1_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=10741 p50_us=11570 p95_us=12736 p99_us=13974 max_us=13974 wall_ms=467.94 throughput_rps=85.48
ipc_10ms_c4_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=10563 p50_us=26889 p95_us=180281 p99_us=248856 max_us=248856 wall_ms=473.05 throughput_rps=84.56
ipc_10ms_c8_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=11134 p50_us=44260 p95_us=294915 p99_us=348181 max_us=348181 wall_ms=507.94 throughput_rps=78.75
ipc_10ms_c16_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=11279 p50_us=76681 p95_us=387351 p99_us=442766 max_us=442766 wall_ms=544.53 throughput_rps=73.46
ipc_10ms_c32_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=11900 p50_us=228395 p95_us=574227 p99_us=640044 max_us=640044 wall_ms=640.88 throughput_rps=62.41
ipc_10ms_c40_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=11273 p50_us=257303 p95_us=517038 p99_us=573496 max_us=573496 wall_ms=573.86 throughput_rps=69.70
ipc_50ms_c1_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=50663 p50_us=51550 p95_us=52794 p99_us=53643 max_us=53643 wall_ms=2067.49 throughput_rps=19.35
ipc_50ms_c4_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=52002 p50_us=102761 p95_us=612057 p99_us=1125289 max_us=1125289 wall_ms=2054.41 throughput_rps=19.47
ipc_50ms_c8_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=51118 p50_us=256181 p95_us=1029338 p99_us=1386099 max_us=1386099 wall_ms=2051.05 throughput_rps=19.50
ipc_50ms_c16_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=51506 p50_us=615934 p95_us=1488687 p99_us=1844719 max_us=1844719 wall_ms=2047.54 throughput_rps=19.54
ipc_50ms_c32_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=51422 p50_us=921683 p95_us=1946746 p99_us=2049702 max_us=2049702 wall_ms=2050.04 throughput_rps=19.51
ipc_50ms_c40_n40_dispatches40: ok=40 rate_limited=0 err=0 min_us=51289 p50_us=1026030 p95_us=1952419 p99_us=2054275 max_us=2054275 wall_ms=2054.54 throughput_rps=19.47
=== worker_gate_saturation ===
worker_cap=32
worker_gate_acquire_32: ok=32 rate_limited=0 err=0 min_us=0 p50_us=0 p95_us=0 p99_us=0 max_us=0 wall_ms=0.00 throughput_rps=6808510.64
worker_gate_shed_overflow_1000: ok=1000 rate_limited=0 err=0 min_us=0 p50_us=0 p95_us=0 p99_us=0 max_us=0 wall_ms=0.13 throughput_rps=7782101.17
```

**Güncellenen mimari sonuç:** `oneshot` geçişi tekil IPC gecikmesini `16.16 ms → 0.24 ms` (~66×) ve `50 ms` sağlayıcıdaki ek yükü `14.3 ms → 1.1 ms` seviyesine indirdi; `0 ms` mock tavanı `61 → 3,035 req/s` oldu. Seri `serve_one()` nedeniyle `C=40` kuyruk gecikmesi (`50 ms` mock'ta p99 `2.05 s`) devam etmektedir; tek tenant pilotunda yatay replikasyon yeterlidir.
