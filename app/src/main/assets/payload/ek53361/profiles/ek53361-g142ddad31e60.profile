# 53361 per-kernel profile (g142ddad31e60) · KMI 6.12 · offline adaptation, not device-tested
# Five links from this image kallsyms and BL return addresses, not inherited from gdf8d34cadbf7:
# worker is the paciasp+stp prologue; prepare_creds+0x28 bl returns at +0x2c; sock_alloc_send_pskb+0x68 bl returns at +0x6c.
# cred_uid_off/fsuid_off/caps_off are the engine write targets from the upstream 6.12 engine profile, not raw BTF member offsets.
release=6.12.58-android16-6-g142ddad31e60-abogki576095858-4k
token=g142ddad31e60
worker_cfi_link=0xffffffc080ea55a4
worker_cfi_link_alt=0x0
selinux_link=0xffffffc0827e7a60
cred_alloc_link=0xffffffc0801935e4
cred_site_low21=0
skbdata_link=0xffffffc080143398
skbdata_site_low21=0x0
cred_req=184
cred_uid_off=0x28
cred_fsuid_off=0x34
cred_caps_off=0x44
target_link=0xffffffc082633dec
do_ni_syscall_link=0xffffffc0803c06c4
sig_enforce_link=0xffffffc0827bdf98
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xe0
skb_head_off=0xd8
skb_users_off=0xec
llpatch_enabled=1
