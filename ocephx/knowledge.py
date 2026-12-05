from __future__ import annotations

import re
from typing import Dict, Set

SECURITY_OPTIONS: Set[str] = set("""
auth_cluster_required auth_service_required auth_client_required auth_supported auth_debug
auth_allow_insecure_global_id_reclaim auth_expose_insecure_global_id_reclaim auth_mon_ticket_ttl
auth_service_ticket_ttl cephx_require_signatures cephx_cluster_require_signatures
cephx_service_require_signatures cephx_sign_messages cephx_require_version cephx_service_require_version
mon_warn_on_insecure_global_id_reclaim mon_warn_on_insecure_global_id_reclaim_allowed
ms_cluster_mode ms_service_mode ms_client_mode ms_mon_cluster_mode ms_mon_service_mode ms_mon_client_mode
ms_bind_msgr1 ms_bind_msgr2 ms_crc_data ms_crc_header ms_bind_ipv4 ms_bind_ipv6
public_network cluster_network public_addr public_bind_addr cluster_addr mon_host mon_addr mon_initial_members
keyring key keyfile admin_socket admin_socket_mode log_file clog_to_monitors
mon_allow_pool_delete mon_allow_pool_size_one osd_pool_default_size osd_pool_default_min_size
mon_warn_on_pool_no_redundancy mon_osd_down_out_interval mon_clock_drift_allowed bluestore_csum_type
osd_dmcrypt_type osd_dmcrypt_key_size osd_objectstore
rgw_frontends rgw_keystone_url rgw_keystone_verify_ssl rgw_keystone_admin_password
rgw_keystone_admin_password_path rgw_keystone_api_version rgw_keystone_admin_user rgw_keystone_admin_token
rgw_s3_auth_use_keystone rgw_ldap_uri rgw_ldap_secret rgw_ldap_binddn rgw_crypt_require_ssl
rgw_crypt_default_encryption_key rgw_crypt_s3_kms_backend rgw_crypt_s3_kms_encryption_keys
rgw_enable_static_website rgw_verify_ssl rgw_enable_ops_log rgw_log_http_headers rgw_trust_forwarded_https
rgw_sts_key rgw_relaxed_s3_bucket_names rgw_enable_apis rgw_dns_name rgw_crypt_vault_token_file
mds_session_blocklist_on_evict mds_session_blocklist_on_timeout client_permissions mgr_initial_modules
debug_auth debug_ms debug_rgw debug_mon debug_osd debug_mds debug_mgr debug_client fsid
""".split())


_DEPRECATED_OPTIONS: Dict[str, str] = {
    "auth_supported": "auth_cluster/service/client_required",
    "mon_osd_full_ratio": "ceph osd set-full-ratio",
    "osd_crush_location": "crush_location",
    "filestore_journal_writeahead": "bluestore",
    "rgw_keystone_admin_token": "rgw_keystone_admin_user / application credentials",
}


_SECRET_NAME_RE = re.compile(
    r"(password|passwd|secret|token|_key$|access_key|secret_key|ssh_identity_key|private_key|credential)", re.I)


_SECRET_EXEMPT_RE = re.compile(
    r"(_path$|_file$|_ttl$|_size$|_len|_length|_type$|_bits$|_mode$|_cache|_expiration|_policy|_enabled$|"
    r"key_size$|_lifetime|verify|_url$|_dir$|^rgw_keystone_admin_user$|_header|_prefix|max_|min_|keyring$|"
    r"_rotation|_attempts|_span$|_hash|^keyfile$|_timeout|public_key|_pub$|_cert$|_crt$)", re.I)


_WEAK_PASSWORDS: Set[str] = {
    "admin", "password", "p@ssw0rd", "passw0rd", "ceph", "ceph123", "changeme", "admin123", "123456",
    "12345678", "secret", "letmein", "default", "dashboard", "qwerty", "welcome", "redhat", "suse",
}


_EXEMPT_CAP_ENTITIES = re.compile(
    r"^(client\.admin|client\.bootstrap-[\w-]+|mon\.?.*|osd\.\d+|mgr\..+|mds\..+|client\.crash(\..+)?|"
    r"client\.ceph-exporter(\..+)?|client\.rgw\..+|client\.radosgw\..+|client\.nfs\..+|client\.iscsi\..+|"
    r"client\.rbd-mirror\..+|client\.rbd-mirror-peer|client\.cephfs-mirror\..+|client\.ceph-mgr-.+)$")


_DAEMON_ENTITY_RE = re.compile(r"^(osd\.\d+|mds\..+|mgr\..+|mon\.?.*)$")


_OLD_RELEASES = ("argonaut", "bobtail", "cuttlefish", "dumpling", "emperor", "firefly", "giant", "hammer",
                 "infernalis", "jewel", "kraken", "luminous", "mimic", "nautilus", "octopus")


_MAINT_FLAGS = ("noout", "nodown", "noup", "noin", "norecover", "nobackfill", "norebalance", "pause",
                "pauserd", "pausewr")
