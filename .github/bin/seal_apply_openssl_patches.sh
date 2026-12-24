#!/bin/bash
# seal: apply the OpenSSL CVE backports vendored in seal-openssl/ to the
# pristine OpenSSL source tree in the current directory, in file-name order,
# then fail unless every fix is present in the tree about to be compiled.
# Every leg that builds the OpenSSL the wheels statically bundle (manylinux,
# macOS, Windows) runs this between extracting the release tarball and
# Configure, so the shipped libssl/libcrypto always carry the fixes.
#
# Usage: seal_apply_openssl_patches.sh <path to seal-openssl/>
set -euxo pipefail
export LC_ALL=C

# Windows passes backslash paths, which bash would read as glob escapes.
PATCH_DIR="${1//\\//}"

# The seal-openssl/ patches arrive with the CVE patches. The unpatched base
# build (version patch only) has no seal-openssl/ directory and compiles the
# pristine OpenSSL release, exactly as the public wheels bundle it.
if ! compgen -G "$PATCH_DIR/*.patch" >/dev/null; then
    echo "seal: no seal-openssl patches in $PATCH_DIR (unpatched base build): building the pristine OpenSSL release"
    exit 0
fi

# Inside a git work tree `git apply` only patches paths below the current
# directory and silently skips the rest, so the tree must stand alone.
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "$(pwd) is inside a git work tree; extract OpenSSL outside it" >&2
    exit 1
fi
test -f VERSION.dat
test -f ssl/statem/statem_clnt.c
test -f crypto/pkcs7/pk7_smime.c

count=0
for p in "$PATCH_DIR"/*.patch; do
    echo "applying $(basename "$p")"
    # A Windows checkout with core.autocrlf=true turns the patch into CRLF,
    # which no longer matches the LF OpenSSL sources; strip the CRs, and keep
    # git from rewriting the patched files with CRLF on the way out.
    tr -d '\r' < "$p" | git -c core.autocrlf=false apply --verbose -
    count=$((count + 1))
done
test "$count" -ge 1

# Fix-line gates, one per vendored patch: fail the build if a fix is absent.
# CVE-2024-12797: RPK verification failure is fatal under SSL_VERIFY_PEER.
if [ -f "$PATCH_DIR/01-CVE-2024-12797.patch" ]; then
    grep -F 'v_ok = ssl_verify_rpk(sc, sc->session->peer_rpk);' ssl/statem/statem_clnt.c
    grep -F 'if (v_ok <= 0 && sc->verify_mode != SSL_VERIFY_NONE) {' ssl/statem/statem_clnt.c
fi
# CVE-2026-45447: PKCS7_verify() frees only the BIOs it pushed, never the
# caller-owned indata BIO.
if [ -f "$PATCH_DIR/02-CVE-2026-45447.patch" ]; then
    grep -F 'while (p7bio != NULL && p7bio != indata) {' crypto/pkcs7/pk7_smime.c
    grep -F 'next = BIO_pop(p7bio);' crypto/pkcs7/pk7_smime.c
fi
# CVE-2026-42769: a rootCaKeyUpdate newWithOld cert is verified against the
# oldWithOld trust anchor, not against itself.
if [ -f "$PATCH_DIR/18-CVE-2026-42769.patch" ]; then
    grep -F 'if (X509_add_cert(chain, issuer, X509_ADD_FLAG_UP_REF))' crypto/cmp/cmp_genm.c
    grep -F 'X509_STORE_CTX_set_flags(csc, X509_V_FLAG_CHECK_SS_SIGNATURE);' crypto/cmp/cmp_genm.c
fi
# CVE-2026-34183: one PATH_RESPONSE per received packet, at most
# QUIC_PATH_RESPONSE_QLEN queued, released once transmitted.
if [ -f "$PATCH_DIR/19-CVE-2026-34183.patch" ]; then
    grep -F '#define QUIC_PATH_RESPONSE_QLEN 32' ssl/quic/quic_channel_local.h
    grep -F '&& ch->path_response_limit < QUIC_PATH_RESPONSE_QLEN) {' ssl/quic/quic_rx_depack.c
    grep -F 'ossl_quic_fifd_pkt_discard_unreliable(&txp->fifd, tpkt);' ssl/quic/quic_txp.c
fi
