# Test bench for the TPM 2.0 profile: a complete software TPM (swtpm/libtpms) driven by the official tpm2-tools and
# tpm2-pytss. The same device scripts run unchanged on a Linux machine with a real TPM (TCTI device:/dev/tpmrm0).
FROM debian:trixie
RUN apt-get update \
 && apt-get install -y --no-install-recommends tpm2-tools swtpm swtpm-tools openssl ca-certificates python3 python3-tpm2-pytss \
 && rm -rf /var/lib/apt/lists/*
COPY start-swtpm.sh /usr/local/bin/start-swtpm
COPY provision-aik.sh /usr/local/bin/provision-aik
COPY hua_proof_tpm.py /usr/local/bin/hua-proof-tpm
RUN chmod 0755 /usr/local/bin/start-swtpm /usr/local/bin/provision-aik /usr/local/bin/hua-proof-tpm && useradd --create-home device
USER device
ENV TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321 HUA_PROOF_TPM_TCTI=swtpm:host=127.0.0.1,port=2321
ENTRYPOINT ["/usr/local/bin/start-swtpm"]
