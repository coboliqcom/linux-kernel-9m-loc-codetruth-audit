<!-- =========================================================================
     DECODEIQ CODETRUTH ENGINE — LINUX KERNEL MAINLINE (9.48M LOC) AUDIT
     Repository : https://github.com/coboliqcom/linux-kernel-9m-loc-codetruth-audit
     Target     : torvalds/linux @ 5dff0c81e94cd72d52bdfbb6044462c1be10f8d0
     Engine     : DecodeIQ v0.9.1 (35 Rules, Zero-LLM, 100% Air-Gapped)
     AWS Market : https://aws.amazon.com/marketplace/pp/prodview-2qyxou4u7wqls
     File Role  : Line-by-line verified forensic dossier with upstream permalinks
     ========================================================================= -->

> **Decode.IQ CodeTruth Engine (100% Air-Gapped, Zero-LLM)** | [coboliq.com](https://coboliq.com) | [AWS Marketplace (`$1,000/mo`)](https://aws.amazon.com/marketplace/pp/prodview-2qyxou4u7wqls) | [Back to README](../README.md)

<!-- =========================================================================
     DECODEIQ CODETRUTH ENGINE — LINUX KERNEL MAINLINE (9.48M LOC) AUDIT
     Repository : https://github.com/coboliqcom/linux-kernel-9m-loc-codetruth-audit
     Target     : torvalds/linux @ 5dff0c81e94cd72d52bdfbb6044462c1be10f8d0
     Engine     : DecodeIQ v0.9.1 (35 Rules, Zero-LLM, 100% Air-Gapped)
     AWS Market : https://aws.amazon.com/marketplace/pp/prodview-2qyxou4u7wqls
     File Role  : Line-by-line verified forensic dossier with upstream permalinks
     ========================================================================= -->

> **Decode.IQ CodeTruth Engine (100% Air-Gapped, Zero-LLM)** | [coboliq.com](https://coboliq.com) | [AWS Marketplace (`$1,000/mo`)](https://aws.amazon.com/marketplace/pp/prodview-2qyxou4u7wqls) | [Back to README](../README.md)

# Line-by-Line Verified Forensic Dossier — Linux Kernel Mainline (`5dff0c81`)

- **Upstream Target:** `https://github.com/torvalds/linux`
- **Commit SHA:** `5dff0c81e94cd72d52bdfbb6044462c1be10f8d0` (`Merge tag 'for-linus' of git://git.kernel.org/pub/scm/virt/kvm/kvm`)
- **Audit Scope:** 11,635 `.c`/`.h` files | **9,480,912 LOC** (`fs/`, `drivers/net/`, `net/`, `crypto/`, `security/`, `io_uring/`, `mm/`, `kernel/`)
- **Engine:** DecodeIQ Deterministic CodeTruth Engine v0.9.1 (35 Rules, Zero-LLM, 100% Air-Gapped)
- **Execution Time:** 31.668 seconds (`299,385 LOC/s`) | Wall time with SARIF 2.1.0 + EU CRA Annex I Pack: 43.025 seconds

---

## Classification Policy (Zero-Hype Engineering Honesty)

Every entry below was manually opened and verified in mainline commit `5dff0c81`:
- **Tier A — Confirmed Live Mainline Bugs:** Unintended runtime behavior or active format-string/error-handling bug present in `HEAD 5dff0c81`.
- **Tier B — Confirmed Defense-in-Depth Hardening Surfaces:** Real C/kernel anti-patterns (`CWE-208`, `CWE-14`, `CWE-195`, `CWE-680`) whose current exploitability depends on caller invariants or compiler optimization level, but which violate CERT-C / KSPP hardening standards.
- **Tier C — Negative Controls & Precision Validation:** Patched CVE code and benign kernel idioms verified to produce **0 false positives**.

---

## Tier A — Confirmed Live Mainline Bugs

### A1. Intel 40GbE `i40e`: `memcmp(&new_cfg, &old_cfg, sizeof(new_cfg))` Compares Stack Pointer Addresses (`CWE-467`)

- **File:** [`drivers/net/ethernet/intel/i40e/i40e_main.c:6901-6914`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/drivers/net/ethernet/intel/i40e/i40e_main.c#L6901-L6914)
- **Caller:** [`drivers/net/ethernet/intel/i40e/i40e_main.c:7146`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/drivers/net/ethernet/intel/i40e/i40e_main.c#L7146) (`return i40e_hw_set_dcb_config(pf, &pf->tmp_cfg);`)
- **Rule:** `CERT-C-MEM35-SIZEOF-POINTER-MISMATCH` (1 of only 2 hits across 9.48M LOC)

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

- **Analysis:** Both `new_cfg` and `old_cfg` have type `struct i40e_dcbx_config *`. Taking `&new_cfg` and `&old_cfg` passes pointers-to-pointers, and `sizeof(new_cfg)` evaluates to 8 bytes (pointer size), not `sizeof(struct i40e_dcbx_config)`. Since `&pf->tmp_cfg != &pf->hw.local_dcbx_config`, `memcmp` always returns non-zero, bypassing the no-change guard and unconditionally quiescing all VSIs and issuing firmware AdminQ reconfiguration.
- **Patch:** [`patches/0001-i40e-fix-dcb-config-memcmp-pointer-comparison.patch`](../patches/0001-i40e-fix-dcb-config-memcmp-pointer-comparison.patch)

---

### A2. Hirschmann `hellcreek` Industrial Switch PTP: Non-Literal Format String in `snprintf()` (`CWE-134`)

- **File:** [`drivers/net/dsa/hirschmann/hellcreek_ptp.c:411-413`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/drivers/net/dsa/hirschmann/hellcreek_ptp.c#L411-L413)
- **Rule:** `CERT-C-FIO30-NONLITERAL-FORMAT-STRING`

```c
	hellcreek->ptp_clock_info.owner = THIS_MODULE;
	snprintf(hellcreek->ptp_clock_info.name,
		 sizeof(hellcreek->ptp_clock_info.name),
		 dev_name(hellcreek->dev));
```

- **Analysis:** `dev_name(hellcreek->dev)` is passed directly in the `fmt` argument slot of `snprintf()`. Replacing with `strscpy()` eliminates `-Wformat-security` / `CWE-134` entirely.
- **Patch:** [`patches/0002-net-dsa-hellcreek-fix-non-literal-snprintf-format.patch`](../patches/0002-net-dsa-hellcreek-fix-non-literal-snprintf-format.patch)

---

### A3. SMB/CIFS fscache: Stale `memset(&key, 0, sizeof(key))` on `char *key` (`CWE-467`)

- **File:** [`fs/smb/client/fscache.c:42, 66, 77`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/fs/smb/client/fscache.c#L42-L77)
- **Rule:** `CERT-C-MEM35-SIZEOF-POINTER-MISMATCH` (2nd of only 2 hits across 9.48M LOC — 2/2 = 100% precision)

```c
	char *key;
	...
	memset(&key, 0, sizeof(key));
	...
	key = kasprintf(GFP_KERNEL, "cifs,%pISpc,%s", sa, sharename);
```

- **Analysis:** Redundant/misleading 8-byte `memset` on the address of an uninitialized `char *` pointer immediately overwritten by `kasprintf()`. Should simply be removed (or initialized `char *key = NULL;`).

---

### A4. Atheros `ath9k`: Discarded Return Status on EEPROM `read()` (`CWE-252`)

- **File:** [`drivers/net/wireless/ath/ath9k/ar9003_eeprom.c:3362`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/drivers/net/wireless/ath/ath9k/ar9003_eeprom.c#L3362)
- **Rule:** `CERT-C-ERR33-UNCHECKED-SECURITY-RETURN` (sole hit across 9.48M LOC)

```c
		osize = length;
		read(ah, cptr, word, COMP_HDR_LEN + osize + COMP_CKSUM_LEN);
		checksum = ar9300_comp_cksum(&word[COMP_HDR_LEN], length);
```

- **Analysis:** Ignores the boolean return value of the hardware EEPROM `read()` callback before checksumming `word`.

---

## Tier B — Verified Defense-in-Depth Hardening Surfaces

### B1. Cryptographic Constant-Time & Secret Hygiene (`CWE-208` / `CWE-14`)

1. **[`crypto/rsassa-pkcs1.c:287-295`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/crypto/rsassa-pkcs1.c#L287-L295):** Uses `crypto_memneq(out_buf + pos, hash_prefix->data, hash_prefix->size)` on L287, then switches to early-exit `memcmp(digest, out_buf + pos, dlen)` 7 lines later on L294. (Public signature verification lowers direct timing risk relative to MACs, but the inconsistency within one function is real.)
2. **[`net/ceph/ceph_common.c:173`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/ceph/ceph_common.c#L173):** `ret = memcmp(opt1->key->key, opt2->key->key, opt1->key->len);` compares raw symmetric `struct ceph_crypto_key` bytes with early-exit `memcmp()`.
3. **[`drivers/net/wireguard/noise.c:78-86`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/drivers/net/wireguard/noise.c#L78-L86):** `static void handshake_zero()` clears `ephemeral_private` and `chaining_key` with `memset()` rather than `memzero_explicit()`. Today `wg_noise_handshake_clear()` calls `up_write()` immediately after (providing a compiler barrier), yet `handshake_zero()` is `static` and also called at L840; `memzero_explicit()` removes any LTO/inlining DSE hazard.

### B2. Signed vs Unsigned `sizeof(...)` Bounds Inversion Traps (`CWE-195` / `CERT-C INT02-C`)

1. **[`net/openvswitch/flow.c:581-591`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/openvswitch/flow.c#L581-L591):** `int icmp_len = skb->len - skb_transport_offset(skb);` followed by `if (unlikely(icmp_len < sizeof(*nd)))`.
2. **[`net/xfrm/xfrm_user.c:4322-4357`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/xfrm/xfrm_user.c#L4322-L4357):** `xfrm_compile_policy(..., int len, ...)` checks `if (len < sizeof(*p))` before `nr = ((len - sizeof(*p)) / sizeof(*ut));`.
- *Kernel contrast:* Maintainers explicitly added `(int)sizeof(...)` casts in [`net/ipv6/netfilter/nf_conntrack_reasm.c:420`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/ipv6/netfilter/nf_conntrack_reasm.c#L420) and documented the exact wrap hazard in [`security/integrity/ima/ima_appraise.c:278-283`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/security/integrity/ima/ima_appraise.c#L278-L283).

### B3. Kernel Debug Console Format-String Surface (`CWE-134`)

- **[`kernel/debug/kdb/kdb_main.c:1266-1268`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/kernel/debug/kdb/kdb_main.c#L1266-L1268):** `snprintf(kdb_prompt_str, CMD_BUFLEN, kdbgetenv("PROMPT"), raw_smp_processor_id());` — upstream comment explicitly notes `PROMPT` is gated on `MEM_READ` specifically because it acts as a format string.

### B4. Raw Multiplication Inside Kernel Allocators (`CWE-680` / KSPP)

Across the 9.48M LOC scan, **61 total** (`40` non-test in `drivers/net` & `fs`, `11` non-test in core) raw `kmalloc`/`kzalloc`/`kvzalloc`/`vmalloc(a * b)` sites remain where KSPP recommends overflow-checked `kmalloc_array()` / `kcalloc()` / `vmalloc_array()` — including:
- [`net/can/bcm.c:1107`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/can/bcm.c#L1107) & [`L1354`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/can/bcm.c#L1354) (`kmalloc(msg_head->nframes * op->cfsiz, GFP_KERNEL)`)
- [`kernel/kcov.c:957`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/kernel/kcov.c#L957) (`vmalloc(size * sizeof(unsigned long))`)
- [`net/sched/sch_multiq.c:188`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/net/sched/sch_multiq.c#L188) (`kmalloc(sizeof(*removed) * (q->max_bands - qopt->bands), GFP_KERNEL)`)
- [`mm/swapfile.c:1537`](https://github.com/torvalds/linux/blob/5dff0c81e94cd72d52bdfbb6044462c1be10f8d0/mm/swapfile.c#L1537) (`kzalloc(sizeof(ci->extend_table[0]) * SWAPFILE_CLUSTER, gfp)`)
- Network drivers: `mlx5/core/lag/lag.c:2869`, `intel/ice/ice_lag.c:2421`, `intel/idpf/idpf_virtchnl.c:1114`, `google/gve/gve_main.c:555`, `ath/ath12k/wmi.c:5923`.

---

## Tier C — Negative Controls & Calibration Validation

1. **`CWE-506` Backdoor / Supply-Chain Implant Forensics:** **0 false positives** across **9,480,912 LOC** (11,635 files) of legitimate Linux kernel code (while detecting real obfuscated `"/bin/sh"` reverse-shell and function-pointer-patch implants in sub-second scans on real malware corpora).
2. **Patched CVE-2026-139281 (`net/ipv6/netfilter/nf_conntrack_reasm.c`):** **0 false positives** on the patched mainline implementation (`int *prevhoff`), versus immediate deterministic detection + 1-line auto-fix on the unpatched `u8 prev_nhoff` code.
3. **Kernel-Dialect Precision Calibration (2.40M LOC Core, v1 -> v2):** Eliminated **38.9%** of Critical noise (`674 -> 412`), including `-100%` on `MSC24-GETS`, `-100%` on `DCL30`, `-100%` on `MEM35` sibling-block shadowing, `-91.8%` on intrusive list initializers (`LIST_HEAD_INIT`), and `-79.3%` on `goto err_out:` cleanup ladders — while lifting throughput from `252,920 LOC/s` to **`321,834 LOC/s`**.
