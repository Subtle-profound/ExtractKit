# 53361 per-kernel profile (gdb3dc12cc397) . KMI 6.1
# 9.514: 从 boot (6).img 的 raw arm64 Image 解出 kallsyms（112,863 条；该镜像为第三种布局：
# offsets 0x12c0310 / relative_base / num_syms / names 0x132e6a0，markers 后接 seqs_of_names，
# token_table[0] 为空串）。内核段 sha256 ac93310a14dadcdf...，linux_banner 落在
# "Linux version 6.1.128-android14-11-gdb3dc12cc397" 上，符号与地址配对已交叉校验。
# 公式：worker=uhid_device_add_worker+0、selinux=selinux_state、cred=prepare_creds+0x20
# （实测该处是 bl kmem_cache_alloc 的返址，+0x1c 处指令为 0x94042587）、
# skb=sock_alloc_send_pskb+0x78、target=coredump_sysctls+0x6c。
# BTF(0x16fae2c)：cred 176 B（uid 4/euid 0x14/fsuid 0x1c/caps 0x38/security 0x78）、
# sk_buff 248 B（head 0xd8/data 0xe0/users 0xec）、uhid_device 9264 B（waitq.self 0x1178、worker 0x2400）。
release=6.1.128-android14-11-gdb3dc12cc397
token=gdb3dc12cc397
worker_cfi_link=0xffffffc008f544d4
worker_cfi_link_alt=0x0
selinux_link=0xffffffc00a7480e8
cred_alloc_link=0xffffffc0080baa48
cred_site_low21=0
skbdata_link=0xffffffc0080544f8
skbdata_site_low21=0x0
cred_req=176
# AUDIT 2026-12-16: these two keys are write starts, not raw BTF field offsets.
# 0x2c high dword lands raw cap_permitted 0x30; 0x3c high dword lands raw cap_bset 0x40.
# Keep cred_uid_off at its original 0x4 (not a capwrite input).
cred_uid_off=0x4
cred_fsuid_off=0x2c
cred_caps_off=0x3c
target_link=0xffffffc00a4e201c
do_ni_syscall_link=0xffffffc008b67ed4
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xe0
skb_head_off=0xd8
sig_enforce_link=0xffffffc00a4adaa0
skb_users_off=0xec
