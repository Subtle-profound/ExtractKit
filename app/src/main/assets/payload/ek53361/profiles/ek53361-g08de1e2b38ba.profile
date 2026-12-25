# 53361 per-kernel profile (g08de1e2b38ba)
# 9.523（用户 m20582）：boot荣耀gt 112sp3.img（100,663,296 B，v4 头 header_size 1584，
# kernel 段 39,578,112 B sha256 c10ef0ded971c810…，raw arm64 Image，release 6.1.157-android14-11-g08de1e2b38ba）。
# 该镜像自带 kallsyms 106,789 符号（base 0xffffffc008000000）+ .BTF 137,342 类型：
# worker=uhid_device_add_worker 0xffffffc008e9db1c（paciasp 入口）、selinux=selinux_state、
# cred_alloc=prepare_creds+0x1c 处 bl kmem_cache_alloc 的返址 0xffffffc0080f6144、
# skbdata=sock_alloc_send_pskb+0x74 处 bl alloc_skb_with_frags 的返址 0xffffffc00812ccc0、
# target=core_pattern+0xf4（= coredump_sysctls+0x6c）。
# 结构偏移按本镜像 .BTF 复核：cred 176 B（uid 0x4/fsuid 0x1c/cap_permitted 0x30/cap_bset 0x40/security 0x78）、
# sk_buff 248 B（head 0xd8/data 0xe0/users 0xec）、uhid_device 9264 B（waitq 0x1170/worker 0x2400/input_buf 0x50）。未真机验证。
release=6.1.157-android14-11-g08de1e2b38ba
token=g08de1e2b38ba
worker_cfi_link=0xffffffc008e9db1c
worker_cfi_link_alt=0x0
selinux_link=0xffffffc00a6fde00
cred_alloc_link=0xffffffc0080f6144
cred_site_low21=0
skbdata_link=0xffffffc00812ccc0
skbdata_site_low21=0x0
cred_req=176
cred_uid_off=0x24
cred_fsuid_off=0x2c
cred_caps_off=0x3c
target_link=0xffffffc00a4932a4
do_ni_syscall_link=0xffffffc0088d4574
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xe0
skb_head_off=0xd8
sig_enforce_link=0xffffffc00a45dc60
skb_users_off=0xec
