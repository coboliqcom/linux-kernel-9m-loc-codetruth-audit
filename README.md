<!-- =========================================================================
     DECODEIQ CODETRUTH ENGINE — LINUX KERNEL MAINLINE (9.48M LOC) AUDIT
     Repository : https://github.com/coboliqcom/linux-kernel-9m-loc-codetruth-audit
     Target     : torvalds/linux @ 5dff0c81e94cd72d52bdfbb6044462c1be10f8d0
     Engine     : DecodeIQ v0.9.1 (35 Rules, Zero-LLM, 100% Air-Gapped)
     AWS Market : https://aws.amazon.com/marketplace/pp/prodview-2qyxou4u7wqls
     File Role  : Repository overview, benchmark summary & verified findings index
     ========================================================================= -->

<!-- =========================================================================
     DECODEIQ CODETRUTH ENGINE — LINUX KERNEL MAINLINE (9.48M LOC) AUDIT
     Repository : https://github.com/coboliqcom/linux-kernel-9m-loc-codetruth-audit
     Target     : torvalds/linux @ 5dff0c81e94cd72d52bdfbb6044462c1be10f8d0
     Engine     : DecodeIQ v0.9.1 (35 Rules, Zero-LLM, 100% Air-Gapped)
     AWS Market : https://aws.amazon.com/marketplace/pp/prodview-2qyxou4u7wqls
     File Role  : Repository overview, benchmark summary & verified findings index
     ========================================================================= -->

# Linux Kernel Mainline (9.48M LOC) — Deterministic CodeTruth & EU CRA Security Audit

<!-- AWS_TOP_BADGE_START -->
> **LIVE on AWS Marketplace (`$1,000/mo` flat per container, 100% Air-Gapped, Zero Sales Calls):** [Decode.IQ (C/C++ Hardening & Safe Rust/Go, EU CRA SARIF/SBOM, IBM i RPG)](https://aws.amazon.com/marketplace/pp/prodview-2qyxou4u7wqls) | [Cobol.IQ (52 Mainframe MCP Tools)](https://aws.amazon.com/marketplace/pp/prodview-bbumbkrkamxq4) | [All Listings](https://aws.amazon.com/marketplace/seller-profile?id=seller-iwwiy7ilmdwok)
> **100% Commercial Output Ownership (`$0` runtime tax):** Ship, modify, or sell audited/hardened code with zero royalties or vendor lock-in.
<!-- AWS_TOP_BADGE_END -->

[![Throughput](https://img.shields.io/badge/Throughput-299%2C385_LOC%2Fs-brightgreen.svg)](reports/BENCHMARK_CONSOLE_LOG.txt)
[![Scale](https://img.shields.io/badge/Linux_Mainline-9.48M_LOC_(11%2C635_files)-blue.svg)](reports/SUMMARY_METRICS.json)
[![Backdoor FP](https://img.shields.io/badge/CWE--506_Backdoor_FPs-0_/_9.48M_LOC-success.svg)](reports/SUMMARY_METRICS.json)
[![Zero LLM](https://img.shields.io/badge/Inference-100%25_Zero--LLM_Air--Gapped-informational.svg)](https://coboliq.com)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Executive Impact:** Enterprise C/C++ estates face EU Cyber Resilience Act (CRA, Regulation (EU) 2024/2847) vulnerability-handling mandates and multi-million-dollar outage risks across legacy infrastructure that cannot wait decades for full rewrites — and cannot send proprietary source code to cloud LLMs. To stress-test deterministic, air-gapped verification at real operating-system scale, we audited **9,480,912 lines** (**11,635 `.c`/`.h` files**) of live mainline **`torvalds/linux`** (commit [`5dff0c81`](https://github.com/torvalds/linux/commit/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0)) in **31.67 seconds** (**299,385 LOC/s**) on a single local workstation using the **DecodeIQ CodeTruth Engine** (`v0.9.1`, 35 CERT-C / MISRA-C:2023 / CWE / EU CRA / CWE-506 rules + **AST-SLS Synaptic Topology**).

**Commercial Takeaway:** In under 45 seconds wall-clock — with zero cloud calls, zero LLM hallucinations, and zero parser crashes — a single air-gapped container produced full SARIF 2.1.0 + EU CRA Annex I technical evidence across 9.48M LOC, surfaced **real, live, unpatched bugs in mainline Linux 6.x** (including a 100%-precision `CWE-467` pointer-comparison bug in Intel's `i40e` 40GbE NIC driver), achieved **0 false positives** for `CWE-506` supply-chain backdoor detection across 9.48M LOC, and ranked **5/5 historical CVE-2021-22555 Netfilter `xt_compat_*` functions** as top signature-free outliers.

---

## 1. Benchmark Summary (`torvalds/linux` @ `5dff0c81`)

Target commit: [`5dff0c81e94cd72d52bdfbb6044462c1be10f8d0`](https://github.com/torvalds/linux/commit/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0) (`Merge tag 'for-linus' of git://git.kernel.org/pub/scm/virt/kvm/kvm`)  
Subsystems audited: `fs/`, `drivers/net/`, `net/`, `crypto/`, `security/`, `io_uring/`, `mm/`, `kernel/`

| Metric | 8-Subsystem Run (`9.48M LOC`) | 6-Subsystem Core Run (`2.40M LOC`) |
|---|---:|---:|
| **Files Scanned (`.c` / `.h`)** | **11,635** | **3,124** |
| **Total Source Lines** | **9,480,912 LOC** | **2,398,947 LOC** |
| **35-Rule Deterministic Scan Time** | **31.668 s** | **7.454 s** |
| **Sustained Throughput** | **299,385 LOC/s** | **321,834 LOC/s** |
| **Total Wall Time (+ SARIF 2.1.0 + EU CRA Pack)** | **43.025 s** | **10.760 s** |
| **Parser Crashes / Non-Zero Exits** | **0** (`EXIT=0`) | **0** (`EXIT=0`) |
| **`CWE-506` Backdoor / Implant False Positives** | **0** | **0** |
| **`CWE-467` (`sizeof(ptr)`) Precision** | **2 / 2 (100% True Positives)** | **0 / 0** |

Full verbatim logs: [`reports/BENCHMARK_CONSOLE_LOG.txt`](reports/BENCHMARK_CONSOLE_LOG.txt)  
Machine-readable metrics: [`reports/SUMMARY_METRICS.json`](reports/SUMMARY_METRICS.json)

### Subsystem Breakdown (9.48M LOC Run)

| Subsystem | Total Findings | Error-Level (`Crit + High`) | Warning-Level (`Medium`) |
|---|---:|---:|---:|
| `drivers/net/` | 61,847 | 10,782 | 51,065 |
| `fs/` | 18,789 | 1,804 | 16,985 |
| `net/` | 15,760 | 1,667 | 14,093 |
| `kernel/` | 8,264 | 809 | 7,455 |
| `mm/` | 3,891 | 426 | 3,465 |
| `security/` | 1,683 | 144 | 1,539 |
| `crypto/` | 979 | 122 | 857 |
| `io_uring/` | 411 | 7 | 404 |
| **Total** | **111,624** | **15,761** | **95,863** |

---

## 2. Live Mainline Bugs Verified Line-by-Line (Ground Truth)

Every finding listed below was manually verified directly against mainline commit `5dff0c81`. We strictly separate **live functional/security bugs** from **defense-in-depth hardening opportunities**.

### 2.1 Live Bug #1 — Intel 40GbE NIC Driver (`i40e`): Pointer Address Comparison Instead of DCB Struct Comparison (`CWE-467`)

- **Upstream location:** [`drivers/net/ethernet/intel/i40e/i40e_main.c:6901-6914`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/drivers/net/ethernet/intel/i40e/i40e_main.c#L6901-L6914) (caller: [`L7146`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/drivers/net/ethernet/intel/i40e/i40e_main.c#L7146))
- **Rule triggered:** `CERT-C-MEM35-SIZEOF-POINTER-MISMATCH` (`CWE-467`) — **1 of only 2 hits across 9,480,912 LOC**
- **Upstream code:**
  ```c
  static int i40e_hw_set_dcb_config(struct i40e_pf *pf,
                                    struct i40e_dcbx_config *new_cfg)
  {
      struct i40e_dcbx_config *old_cfg = &pf->hw.local_dcbx_config;
      int ret;

      /* Check if need reconfiguration */
      if (!memcmp(&new_cfg, &old_cfg, sizeof(new_cfg))) {
          dev_dbg(&pf->pdev->dev, "No Change in DCB Config required.\n");
          return 0;
      }

      /* Config change disable all VSIs */
      i40e_pf_quiesce_all_vsi(pf);
  ```
- **Root cause & operational impact:** Both `new_cfg` and `old_cfg` are `struct i40e_dcbx_config *` pointers. Passing `&new_cfg`, `&old_cfg`, and `sizeof(new_cfg)` (8 bytes on x86_64) compares **the two pointer addresses on the stack**, never the contents of the DCBX configuration structures. Because `i40e_dcb_sw_default_config()` calls `i40e_hw_set_dcb_config(pf, &pf->tmp_cfg)` while `old_cfg` points to `&pf->hw.local_dcbx_config`, the two addresses can **never** match — rendering the early-return fast-path dead code and triggering `i40e_pf_quiesce_all_vsi(pf)` (disabling all VSIs) plus AdminQ HW reprogramming on every invocation even when DCB configuration is unchanged.
- **Minimal fix:** `if (!memcmp(new_cfg, old_cfg, sizeof(*new_cfg)))` — ready patch in [`patches/0001-i40e-fix-dcb-config-memcmp-pointer-comparison.patch`](patches/0001-i40e-fix-dcb-config-memcmp-pointer-comparison.patch) (verified with `git apply --check`).

### 2.2 Live Bug #2 — Hirschmann Industrial Ethernet Switch PTP Driver: Non-Literal Format String (`CWE-134`)

- **Upstream location:** [`drivers/net/dsa/hirschmann/hellcreek_ptp.c:411-413`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/drivers/net/dsa/hirschmann/hellcreek_ptp.c#L411-L413)
- **Rule triggered:** `CERT-C-FIO30-NONLITERAL-FORMAT-STRING` (`CWE-134`)
- **Upstream code:**
  ```c
  snprintf(hellcreek->ptp_clock_info.name,
           sizeof(hellcreek->ptp_clock_info.name),
           dev_name(hellcreek->dev));
  ```
- **Root cause:** Passes runtime `dev_name(hellcreek->dev)` directly as the `snprintf()` format specifier instead of `strscpy()` or `"%s"`. Any `%` sequence in the device name is interpreted as a format directive (`-Wformat-security`).
- **Minimal fix:** Ready patch in [`patches/0002-net-dsa-hellcreek-fix-non-literal-snprintf-format.patch`](patches/0002-net-dsa-hellcreek-fix-non-literal-snprintf-format.patch) (verified with `git apply --check`).

### 2.3 Live Defect #3 — SMB/CIFS fscache: Leftover `memset(&key, 0, sizeof(key))` on `char *` Pointer (`CWE-467`)

- **Upstream location:** [`fs/smb/client/fscache.c:42, 66, 77`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/fs/smb/client/fscache.c#L42-L77)
- **Rule triggered:** `CERT-C-MEM35-SIZEOF-POINTER-MISMATCH` (`CWE-467`) — **the 2nd of 2 hits across 9,480,912 LOC (100% precision)**
- **Root cause:** `key` is declared as `char *key;` (L42), zeroed via `memset(&key, 0, sizeof(key));` (L66, zeroing an 8-byte stack pointer — a leftover from refactoring an array to `kasprintf`), then unconditionally overwritten at L77 (`key = kasprintf(...)`).

### 2.4 Live Defect #4 — Atheros `ath9k` Wi-Fi EEPROM: Unchecked Hardware `read()` Status (`CWE-252`)

- **Upstream location:** [`drivers/net/wireless/ath/ath9k/ar9003_eeprom.c:3362`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/drivers/net/wireless/ath/ath9k/ar9003_eeprom.c#L3362)
- **Rule triggered:** `CERT-C-ERR33-UNCHECKED-SECURITY-RETURN` (`CWE-252`) — **the sole hit across 9,480,912 LOC**
- **Root cause:** `read(ah, cptr, word, COMP_HDR_LEN + osize + COMP_CKSUM_LEN);` discards the boolean hardware read status before computing `ar9300_comp_cksum` over `word`.

---

## 3. Signature-Free Validation: 5/5 Hit Rate on Historical CVE-2021-22555 Surface (`net/netfilter/x_tables.c`)

To verify that our **AST-SLS Synaptic Topology** anomaly engine detects real structural hazard concentration **without signatures, CVE lists, or LLMs**, we ran it blindly on [`net/netfilter/x_tables.c`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/netfilter/x_tables.c) (2,222 LOC, 119 extracted code blocks):

```text
  [3B] AST-SLS SYNAPTIC TOPOLOGY OUTLIERS (SIGNATURE-FREE ANOMALY RADAR)
      #1 [CRITICAL_OUTLIER] xt_compat_match_from_user  [L797-L821]   | score=3.45 (geo_z=+3.06, spec_z=+4.72, order_z=+2.64) | MEM_CTRL_HAZARD (+3.1s)
      #2 [CRITICAL_OUTLIER] xt_check_entry_match       [L591-L619]   | score=3.22 (geo_z=+2.76, spec_z=+5.11, order_z=+1.76) | CALL_COUPLING (+2.0s)
      #3 [CRITICAL_OUTLIER] xt_compat_match_to_user    [L830-L852]   | score=2.98 (geo_z=+2.20, spec_z=+4.43, order_z=+2.64) | ARITH_COMPLEXITY (+1.8s)
      #4 [CRITICAL_OUTLIER] xt_compat_target_to_user   [L1252-L1274] | score=2.83 (geo_z=+2.20, spec_z=+4.43, order_z=+2.05) | ARITH_COMPLEXITY (+1.8s)
      #5 [CRITICAL_OUTLIER] xt_compat_target_from_user [L1224-L1249] | score=2.23 (geo_z=+2.32, spec_z=+2.63, order_z=+1.60) | ARITH_COMPLEXITY (+2.0s)
```

- **Result:** **All 5 of the top 5 signature-free outliers** out of 119 blocks are the exact Netfilter compatibility translation functions (`xt_compat_*` / `xt_check_entry_match`) where the 15-year-old Kubernetes/Docker container-escape vulnerability **CVE-2021-22555** (and **CVE-2016-3134**) resided.
- **Control check (Zero False Positive on Patched Code):** On mainline [`net/ipv6/netfilter/nf_conntrack_reasm.c`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/ipv6/netfilter/nf_conntrack_reasm.c#L399-L420), where **CVE-2026-139281** (`u8 prev_nhoff`) is already patched to `int`, the engine produced **0 alerts** (whereas on the unpatched version it pinpoints the exact 1-line fix — see [`coboliqcom/cve-2026-139281-ipv6-conntrack-safe-rust`](https://github.com/coboliqcom/cve-2026-139281-ipv6-conntrack-safe-rust)).

Full audit excerpt: [`reports/XTABLES_SYNAPTIC_TOPOLOGY_AUDIT.txt`](reports/XTABLES_SYNAPTIC_TOPOLOGY_AUDIT.txt)

---

## 4. Additional Verified Defense-in-Depth Hardening Surfaces

Full line-by-line forensic breakdown (including honest threat-model context for each item) is documented in [`reports/VERIFIED_FINDINGS_FORENSIC_DOSSIER.md`](reports/VERIFIED_FINDINGS_FORENSIC_DOSSIER.md):

| Subsystem & File | Class | Verified Finding & Honest Context |
|---|---|---|
| [`crypto/rsassa-pkcs1.c:287 vs 294`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/crypto/rsassa-pkcs1.c#L287-L295) | `CWE-208` | Uses `crypto_memneq()` at L287 for the ASN.1 hash prefix, then early-exit `memcmp()` 7 lines below at L294 for the digest comparison. |
| [`net/ceph/ceph_common.c:173`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/ceph/ceph_common.c#L173) | `CWE-208` | Early-exit `memcmp(opt1->key->key, opt2->key->key, ...)` on raw symmetric Ceph secret keys (`struct ceph_crypto_key`). |
| [`drivers/net/wireguard/noise.c:78-86`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/drivers/net/wireguard/noise.c#L78-L86) | `CWE-14` | `static handshake_zero()` uses `memset()` instead of `memzero_explicit()` for Curve25519 `ephemeral_private` & `chaining_key` (safe behind `up_write` today, vulnerable to LTO/inlining DSE if ever called on a teardown path). |
| [`net/openvswitch/flow.c:581-591`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/openvswitch/flow.c#L581-L591) & [`net/xfrm/xfrm_user.c:4353`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/xfrm/xfrm_user.c#L4353) | `CWE-195` | Signed `int` length (`icmp_len`, `len`) compared directly against unsigned `sizeof(...)` without `(int)` cast — the exact bug class warned against in [`security/integrity/ima/ima_appraise.c:278-283`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/security/integrity/ima/ima_appraise.c#L278-L283). |
| [`kernel/debug/kdb/kdb_main.c:1267`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/kernel/debug/kdb/kdb_main.c#L1267) | `CWE-134` | `snprintf(..., kdbgetenv("PROMPT"), ...)` — non-literal format string explicitly acknowledged in the upstream comment at L1266 (`PROMPT can only be set if we have MEM_READ permission`). |
| `net/can/bcm.c`, `kernel/kcov.c`, `net/sched/sch_multiq.c`, `mlx5`, `ice`, `idpf`, `gve`, `ath12k` (`40` non-test sites) | `CWE-680` | Raw `kmalloc`/`kzalloc`/`vmalloc(a * b)` allocations instead of overflow-checked `kmalloc_array`/`kcalloc`/`vmalloc_array` per KSPP guidelines. |

---

## 5. Repository Layout

```text
linux-kernel-9m-loc-codetruth-audit/
├── README.md                                                     # Executive summary & verified results
├── LICENSE                                                       # Apache-2.0 (Linux excerpts remain GPL-2.0)
├── patches/
│   ├── 0001-i40e-fix-dcb-config-memcmp-pointer-comparison.patch  # Live Intel i40e CWE-467 patch (git apply verified)
│   └── 0002-net-dsa-hellcreek-fix-non-literal-snprintf-format.patch # Live Hirschmann PTP CWE-134 patch (git apply verified)
└── reports/
    ├── SUMMARY_METRICS.json                                      # Exact per-subsystem, per-rule & calibration metrics
    ├── VERIFIED_FINDINGS_FORENSIC_DOSSIER.md                     # Line-by-line verified dossier with upstream permalinks
    ├── XTABLES_SYNAPTIC_TOPOLOGY_AUDIT.txt                       # Signature-free 5/5 outlier report on net/netfilter/x_tables.c
    └── BENCHMARK_CONSOLE_LOG.txt                                 # Verbatim 9.48M LOC & 2.40M LOC benchmark output
```

---

## Related Open Proof Repositories (`coboliqcom`)

- [`cve-2026-139281-ipv6-conntrack-safe-rust`](https://github.com/coboliqcom/cve-2026-139281-ipv6-conntrack-safe-rust) — Byte-level PoC & `#![forbid(unsafe_code)]` Safe Rust immunity proof for the 21-year-old Linux IPv6 firewall bypass
- [`cJSON-hardened`](https://github.com/coboliqcom/cJSON-hardened) — 100% drop-in hardened fork of `cJSON` (40k+ stars, 12/12 green CI across Linux & macOS)
- [`darpa-tractor`](https://github.com/coboliqcom/darpa-tractor) — Deterministic C-to-Safe-Rust verification suite on MIT Lincoln Lab DARPA TRACTOR corpus
- [`tinycrypt-hardened-c`](https://github.com/coboliqcom/tinycrypt-hardened-c) & [`safestringlib-hardened-c`](https://github.com/coboliqcom/safestringlib-hardened-c) — Maintained hardened forks of Intel's archived C security libraries

**Enterprise EU CRA Compliance & Air-Gapped C/C++ Auditing:** [coboliq.com](https://coboliq.com) | [AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-2qyxou4u7wqls)
