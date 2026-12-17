# 53361 per-kernel profile (g3cb4124251e1) . KMI 6.1
# 9.534: generated from boot (8).img (67,108,864 B sha256 97e1c1ce2eebf89d...),
# kernel segment 35,854,848 B sha256 84bacb4f45fd9711..., raw arm64 Image,
# release 6.1.157-android14-11-maybe-dirty (no build token in the banner -> synthetic token).
# kallsyms self-parsed: 103,136 entries, base 0xffffffc008000000 (layout B).
# worker=uhid_device_add_worker (paciasp), selinux=selinux_state,
# cred_alloc=prepare_creds+0x20 (bl kmem_cache_alloc; +0x24 mov x19,x0),
# skbdata=sock_alloc_send_pskb+0x78, target=core_pattern+0xf4 (zero-filled tail).
# No sig_enforce symbol in this image -> no sig_enforce_link line.
# Struct offsets re-checked against this image's .BTF: cred 0xb0 (uid 4/fsuid 0x1c/caps 0x38),
# sk_buff 0xf8 (head 0xd8/data 0xe0/users 0xec), uhid_device 0x2430 (worker 0x2400).
release=6.1.157-android14-11-maybe-dirty
token=g3cb4124251e1
worker_cfi_link=0xffffffc008bfb314
worker_cfi_link_alt=0x0
selinux_link=0xffffffc00a2909a8
cred_alloc_link=0xffffffc0080e4f24
cred_site_low21=0
skbdata_link=0xffffffc008d41c04
skbdata_site_low21=0x0
cred_req=176
# AUDIT 2026-12-16: these two keys are write starts, not raw BTF field offsets.
# 0x2c high dword lands raw cap_permitted 0x30; 0x3c high dword lands raw cap_bset 0x40.
# Keep cred_uid_off at its original 0x4 (not a capwrite input).
cred_uid_off=0x4
cred_fsuid_off=0x2c
cred_caps_off=0x3c
target_link=0xffffffc00a114274
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xe0
skb_head_off=0xd8
skb_users_off=0xec
