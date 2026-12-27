# The whole laboratory in one container: simulated devices, router, firewall and the computer of the operator.
# It has no access to a real network (see compose.yaml).
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      dnsutils iperf3 iproute2 iputils-ping lldpd nftables nmap openssh-client openssh-server openssl \
      python3 python3-pip python3-venv snmp snmpd tcpdump tshark \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /rux
COPY pyproject.toml README.md LICENSE THIRD_PARTY_NOTICES.md ./
COPY src src
COPY lab lab
COPY tests tests
RUN python3 -m venv /venv && /venv/bin/pip install --no-cache-dir ".[snmp]" pytest pytest-timeout
ENV PATH=/venv/bin:$PATH RUX_HOME=/data
VOLUME /data
ENTRYPOINT ["/venv/bin/python", "lab/lab.py", "shell"]
