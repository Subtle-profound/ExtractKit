# 53361 per-kernel profile (g1717db422626)
# 9.522（用户 m20377）：boot_a_20261128_203158.img（100,663,296 B，v4 头 header_size 1584，
# kernel 段 36,559,360 B sha256 4bac33ecab6b52cd…，raw arm64 Image，release 6.6.30-android15-8-g1717db422626-abogki388572729-4k）。
# 由该镜像自带 kallsyms（107,469 符号，base 0xffffffc080000000）实测：
# worker=uhid_device_add_worker（paciasp 入口）、selinux=selinux_state、
# cred_alloc=prepare_creds+0x1c 处 bl kmem_cache_alloc 的返址、
# skbdata=sock_alloc_send_pskb+0x74 处 bl alloc_skb_with_frags 的返址、target=core_pattern+0xf4。
# 结构偏移用该镜像 .BTF 复核：cred 184B（uid 0x8/fsuid 0x20/cap_permitted 0x38/cap_effective 0x40/security 0x80）、
# sk_buff 240B（head 0xd0/data 0xd8/users 0xe4）、uhid_device 9264B（worker 0x2400）。未真机验证。
release=6.6.30-android15-8-g1717db422626-abogki388572729-4k
token=g1717db422626
worker_cfi_link=0xffffffc080e6347c
worker_cfi_link_alt=0x0
selinux_link=0xffffffc08232ac58
cred_alloc_link=0xffffffc080342428
cred_site_low21=0
skbdata_link=0xffffffc080146ebc
skbdata_site_low21=0x0
cred_req=184
cred_uid_off=0x28
cred_fsuid_off=0x34
cred_caps_off=0x44
target_link=0xffffffc0821bf82c
do_ni_syscall_link=0xffffffc0808a4b88
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xd8
skb_head_off=0xd0
skb_users_off=0xe4
