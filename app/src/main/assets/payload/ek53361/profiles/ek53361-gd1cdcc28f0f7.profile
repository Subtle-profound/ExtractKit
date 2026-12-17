# 53361 per-kernel profile (gd1cdcc28f0f7); five links from kallsyms, layouts from this kernel BTF/code
# AUDIT 2026-12-16 fail-closed: no re-parsed 5.15 BTF or deterministic code proof was obtained.
# The old numeric values below are retained as historical draft data, NOT verified targets.
# Both capwrite target semantics and uhid waitq raw-base vs head.next are unproven here.
# chain2 covers safegate/credleak/capwrite, so the launchers must not enter it at all.
chain2_enabled=0
cred_write_targets_verified=0
uhid_waitq_layout_verified=0
release=5.15.194-android13-8-gd1cdcc28f0f7
token=gd1cdcc28f0f7
worker_cfi_link=0xffffffc009293198
worker_cfi_link_alt=0x0
selinux_link=0xffffffc00b4915f8
cred_alloc_link=0xffffffc00803e170
cred_site_low21=0
skbdata_link=0xffffffc009438904
skbdata_site_low21=0x0
cred_req=176
cred_uid_off=0x4
cred_fsuid_off=0x1c
cred_caps_off=0x38
target_link=0xffffffc00b1cdbf4
uhid_waitq_off=0x1170
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xd0
skb_head_off=0xc8
skb_users_off=0xdc
sig_enforce_link=0xffffffc00b197688
