# 53361 per-kernel profile (g893e848657cc)  kaslrleak worker_cfi_link for EK-99235
# 5 anchors from boot.img kallsyms; 9.767 corrected cred/skb to actual BL returns
# (prepare_creds+0x20 / sock_alloc_send_pskb+0x224), worker entry byte-verified.
# struct offsets inherited from 6.6.118 sibling g554929766a0d (same KMI/minor).
release=6.6.118-android15-8-g893e848657cc-4k
token=g893e848657cc
worker_cfi_link=0xffffffc080cbfec0
worker_cfi_link_alt=0x0
selinux_link=0xffffffc08218f048
cred_alloc_link=0xffffffc0800e565c
cred_site_low21=0
skbdata_link=0xffffffc080e09c44
skbdata_site_low21=0x0
cred_req=184
cred_uid_off=0x28
cred_fsuid_off=0x34
cred_caps_off=0x44
target_link=0xffffffc082000e54
do_ni_syscall_link=0xffffffc080021508
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xd8
skb_head_off=0xd0
skb_users_off=0xe4
