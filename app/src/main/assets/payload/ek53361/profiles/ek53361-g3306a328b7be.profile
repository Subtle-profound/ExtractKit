# 53361 per-kernel profile (g3306a328b7be) . KMI 6.1
# 9.530: generated from boot (7).img kernel kallsyms (39,578,112 B, sha256 d5c608710272fc75...).
# Formula re-proved on boot (4).img (g8ad5c88ab453) first: worker=uhid_device_add_worker+0,
# selinux=selinux_state, cred=prepare_creds+0x20, skb=sock_alloc_send_pskb+0x78,
# target=core_pattern+0xf4 (== coredump_sysctls+0x6c, ctl_table[3] stride 0x40 byte-checked).
# BTF(boot 7): cred 0xb0 (uid 4/euid 0x14/fsuid 0x1c/securebits 0x24/cap_permitted 0x30/
# cap_effective 0x38/security 0x78), sk_buff 0xf8 (head 0xd8/data 0xe0/users 0xec),
# uhid_device 0x2430 (waitq 0x1170/worker 0x2400/input_buf 0x50). Same cred family as g8ad5.
# Anchors: worker 0xffffffc008e9d314 / selinux 0xffffffc00a6fde00 / prepare_creds 0xffffffc0080f63d0 /
# sock_alloc_send_pskb 0xffffffc00812cef4 / core_pattern 0xffffffc00a4931b0 / sig_enforce 0xffffffc00a45dc60.
# NOT verified on a real device yet (tested=false).
release=6.1.157-android14-11-g3306a328b7be
token=g3306a328b7be
worker_cfi_link=0xffffffc008e9d314
worker_cfi_link_alt=0x0
selinux_link=0xffffffc00a6fde00
cred_alloc_link=0xffffffc0080f63f0
cred_site_low21=0
skbdata_link=0xffffffc00812cf6c
skbdata_site_low21=0x0
cred_req=176
# AUDIT 2026-12-16: these two keys are write starts, not raw BTF field offsets.
# 0x2c high dword lands raw cap_permitted 0x30; 0x3c high dword lands raw cap_bset 0x40.
# Keep cred_uid_off at its original 0x4 (not a capwrite input).
cred_uid_off=0x4
cred_fsuid_off=0x2c
cred_caps_off=0x3c
target_link=0xffffffc00a4932a4
do_ni_syscall_link=0xffffffc0088d3d6c
sig_enforce_link=0xffffffc00a45dc60
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xe0
skb_head_off=0xd8
skb_users_off=0xec
