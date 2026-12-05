from __future__ import annotations

from typing import Dict, Tuple

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "conf": ("ceph-hardened.conf", """# ── OCephX hardened baseline — /etc/ceph/ceph.conf (Reef / Squid) ──
# chmod 0644 root:root   ·   keyrings: chmod 0600 (0640 root:ceph for daemons)
[global]
fsid                     = 3f1c2b7e-5a4d-4e8b-9c3a-1d2e3f4a5b6c
mon_host                 = [v2:10.0.0.1:3300,v1:10.0.0.1:6789],[v2:10.0.0.2:3300,v1:10.0.0.2:6789],[v2:10.0.0.3:3300,v1:10.0.0.3:6789]
public_network           = 10.0.0.0/24
cluster_network          = 10.0.1.0/24

# cephx everywhere, signed messages, CVE-2021-20288 closed
auth_cluster_required    = cephx
auth_service_required    = cephx
auth_client_required     = cephx
cephx_require_signatures = true
cephx_cluster_require_signatures = true
cephx_service_require_signatures = true
cephx_sign_messages      = true
auth_allow_insecure_global_id_reclaim = false

# msgr2 on-wire encryption (AES-GCM) — clients need Nautilus+ / kernel 5.11+
ms_bind_msgr2            = true
ms_cluster_mode          = secure
ms_service_mode          = secure
ms_client_mode           = secure
ms_mon_cluster_mode      = secure
ms_mon_service_mode      = secure
ms_mon_client_mode       = secure

# data protection
osd_pool_default_size    = 3
osd_pool_default_min_size = 2
mon_allow_pool_delete    = false
mon_warn_on_pool_no_redundancy = true

[osd]
# OSDs are deployed with dm-crypt (cephadm OSD spec: encrypted: true)
osd_dmcrypt_type         = luks
bluestore_csum_type      = crc32c

[mgr]
mgr/dashboard/ssl                       = true
mgr/dashboard/server_addr               = 10.0.0.1
mgr/dashboard/PWD_POLICY_ENABLED        = true
mgr/dashboard/PWD_POLICY_MIN_LENGTH     = 12
mgr/dashboard/USER_PWD_EXPIRATION_SPAN  = 90
mgr/dashboard/ACCOUNT_LOCKOUT_ATTEMPTS  = 5
mgr/dashboard/JWT_TOKEN_TTL             = 3600
mgr/dashboard/AUDIT_API_ENABLED         = true

[client.rgw.gw1]
rgw_frontends            = beast ssl_endpoint=10.0.0.10:443 ssl_certificate=/etc/ceph/rgw.pem ssl_options=no_sslv2:no_sslv3:no_tlsv1:no_tlsv1_1
rgw_crypt_require_ssl    = true
rgw_enable_ops_log       = true
rgw_keystone_url         = https://keystone.example.internal:5000
rgw_keystone_api_version = 3
rgw_keystone_verify_ssl  = true
rgw_keystone_admin_user  = rgw
rgw_keystone_admin_password_path = /etc/ceph/keystone.secret
"""),
    "dashboard": ("ceph-dashboard-hardening.sh", """#!/bin/sh
# ── OCephX hardened baseline — Ceph Dashboard / mgr (run on an admin node) ──
set -e
ceph config set mgr mgr/dashboard/ssl true
ceph dashboard set-ssl-certificate -i /etc/ceph/dashboard.crt
ceph dashboard set-ssl-certificate-key -i /etc/ceph/dashboard.key
ceph config set mgr mgr/dashboard/server_addr 10.0.0.1          # management network only
ceph dashboard set-pwd-policy-enabled true
ceph dashboard set-pwd-policy-min-length 12
ceph dashboard set-user-pwd-expiration-span 90
ceph dashboard set-account-lockout-attempts 5
ceph dashboard set-jwt-token-ttl 3600
ceph dashboard set-audit-api-enabled true
ceph dashboard set-grafana-api-ssl-verify True
ceph dashboard set-rgw-api-ssl-verify True
ceph mgr module disable restful || true
# replace the bootstrap 'admin' account with named administrators:
#   ceph dashboard ac-user-create alice -i /root/alice.pw administrator && rm -f /root/alice.pw
#   ceph dashboard ac-user-delete admin
ceph config set mon auth_allow_insecure_global_id_reclaim false
ceph config set mon mon_allow_pool_delete false
"""),
    "caps": ("ceph-least-privilege-caps.sh", """#!/bin/sh
# ── OCephX hardened baseline — least-privilege cephx identities ──
# RBD consumer limited to its pools
ceph auth get-or-create client.vms mon 'profile rbd' osd 'profile rbd pool=vms, profile rbd-read-only pool=images' mgr 'profile rbd pool=vms'
# CephFS tenant limited to a sub-tree (root_squash on the rest)
ceph fs authorize cephfs client.tenant1 /tenants/tenant1 rw
# Application object access within one namespace
ceph auth get-or-create client.app mon 'allow r' osd 'allow rw pool=appdata namespace=app1'
# Export keyrings owner-only
ceph auth get client.vms -o /etc/ceph/ceph.client.vms.keyring && chmod 0600 /etc/ceph/ceph.client.vms.keyring
# client.admin keyring lives on admin/mon nodes only:
#   rm -f /etc/ceph/ceph.client.admin.keyring    (on OSD / RGW / client hosts)
# Rotate a key without downtime (Reef+):
#   ceph auth rotate client.app
"""),
}


def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("conf", "dashboard", "caps"))
