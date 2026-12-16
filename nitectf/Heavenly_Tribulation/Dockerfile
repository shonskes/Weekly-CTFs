FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends socat \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 ctf

WORKDIR /srv
COPY azureheavenSect libc.so.6 ld-linux-x86-64.so.2 ./
COPY flag /flag
RUN chmod 755 azureheavenSect ld-linux-x86-64.so.2 && chmod 644 libc.so.6 \
    && chown root:root /flag && chmod 444 /flag

USER ctf
ENV GLIBC_TUNABLES=glibc.cpu.hwcaps=SHSTK
EXPOSE 1337
CMD ["socat", "-T30", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:/srv/ld-linux-x86-64.so.2 --library-path /srv /srv/azureheavenSect,stderr"]
