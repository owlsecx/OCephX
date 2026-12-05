# OCephX — offline Ceph storage-cluster configuration auditor.
#
# Audits ceph.conf, keyrings and related config for cephx authentication,
# msgr2 / wire encryption, keyring permissions and capabilities, RGW, CephFS
# and dashboard exposure. Strictly read-only and offline — it never connects to
# a cluster.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

__version__ = "1.0.1"
__author__ = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
