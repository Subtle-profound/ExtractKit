# 53361 per-kernel profile (g160d27909d27)
# 9.513（用户 m18997）：AAK-AN00_11.0.0.125_6.6.139_boot.img（100,663,296 B，v4 头，
# kernel 段 37,263,872 B sha256 3f2de73fb1269464…，raw arm64 Image，release 6.6.139-android15-8-g160d27909d27-abogki586174352-4k）。
# 由该镜像自带 kallsyms（111,618 符号，base 0xffffffc080000000）按公式生成：worker=uhid_device_add_worker+0、
# selinux=selinux_state、cred_alloc=prepare_creds+0x20、skbdata=sock_alloc_send_pskb+0x78、target=core_pattern+0xf4。
# 结构偏移按 6.6 家族继承，并用该镜像 .BTF 复核（cred 184B / sk_buff 240B head 0xd0 data 0xd8 users 0xe4 /
# uhid_device 9264B waitq 0x1170 worker 0x2400 / input_dev 1632B，与 6.6.118 逐项一致）。未真机验证。
release=6.6.139-android15-8-g160d27909d27-abogki586174352-4k
token=g160d27909d27
worker_cfi_link=0xffffffc080ecd6f4
worker_cfi_link_alt=0x0
selinux_link=0xffffffc0823db420
cred_alloc_link=0xffffffc08023ba7c
cred_site_low21=0
skbdata_link=0xffffffc08012c63c
skbdata_site_low21=0x0
cred_req=184
cred_uid_off=0x28
cred_fsuid_off=0x34
cred_caps_off=0x44
target_link=0xffffffc082262004
do_ni_syscall_link=0xffffffc0809153b8
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xd8
skb_head_off=0xd0
skb_users_off=0xe4
