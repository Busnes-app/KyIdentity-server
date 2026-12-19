# Throwaway Samba AD DC for the KyIdentity AD e2e test (scripts/e2e-samba-ad.sh).
# Provisioning happens at run time; the image only carries the packages.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache samba-dc samba-client krb5 openldap-clients openssl python3 bash
# The container idles until the test script copies in certificates and provisions.
CMD ["sleep", "infinity"]
