#!/bin/sh
# Maps environment variables to openflux flags and, in raw mode, installs the kernel-RST-drop
# rule *inside this container's netns*.
#
# Why the rule: a raw-mode exit node's TCP connections live in a userspace (gVisor) stack, so
# the kernel has no socket for them and answers every inbound SYN-ACK with an RST, tearing the
# tunnel down. Confining the DROP to the container netns is the scoped variant of upstream's
# host-wide rule - it cannot affect the host or other containers.
#
# Proxy mode needs none of that: it terminates flows in gVisor and re-dials them from a real
# kernel socket, so no raw socket, no NET_ADMIN and no iptables rule are involved. That is what
# makes `MODE=proxy` safe to run with network_mode: host.
set -eu

role="${ROLE:-client}"
transport="${TRANSPORT:-yandex}"
listen="${SOCKS5_LISTEN:-:1080}"
mode="${MODE:-raw}"

case "$role" in
  client|exit-node) ;;
  *)
    echo "ROLE must be 'client' or 'exit-node' (got '$role')" >&2
    exit 2
    ;;
esac

# Keep in step with the switch in cmd/openflux-node/main.go: an unknown name there is a fatal
# error at startup, and failing here just makes the message arrive before the transport starts.
case "$transport" in
  yandex|boards|volga|oneme|cupsonline|mailru|mts|telemost|yandex_multistream|ktalk|dion) ;;
  *)
    echo "TRANSPORT must be one of yandex, boards, volga, oneme, cupsonline, mailru, mts, telemost, yandex_multistream, ktalk, dion (got '$transport')" >&2
    exit 2
    ;;
esac

case "$mode" in
  raw|proxy) ;;
  *)
    echo "MODE must be 'raw' or 'proxy' (got '$mode')" >&2
    exit 2
    ;;
esac

set -- "--$role" --transport "$transport"

if [ "$role" = client ]; then
  set -- "$@" --socks5 "$listen"
fi

if [ -n "${URL:-}" ]; then
  set -- "$@" --url "$URL"
fi
if [ -n "${URLS:-}" ]; then
  set -- "$@" --urls "$URLS"
fi
if [ -n "${MAX_TOKEN:-}" ]; then
  set -- "$@" --maxToken "$MAX_TOKEN"
fi
if [ -n "${MAX_UID:-}" ]; then
  set -- "$@" --maxUid "$MAX_UID"
fi
if [ -n "${LOCAL_IP:-}" ]; then
  # Optional: pin the egress IP (alias IP) so the RST drop could be scoped
  # with `-s <ip>` too; inside a dedicated container netns it's usually
  # unnecessary.
  set -- "$@" --local-ip "$LOCAL_IP"
fi

if [ "$role" = exit-node ]; then
  set -- "$@" --mode "$mode"

  # The client's traffic leaves through this SOCKS5 proxy while transport connections keep
  # going direct. The binary ignores it in raw mode, which has no dial to redirect.
  if [ -n "${EXIT_PROXY:-}" ]; then
    set -- "$@" --exit-proxy "$EXIT_PROXY"
  fi
  if [ -n "${PORT_RANGE_SIZE:-}" ]; then
    set -- "$@" --port-range-size "$PORT_RANGE_SIZE"
  fi
  if [ -n "${CAPTCHA_SOLVE_MODE:-}" ]; then
    set -- "$@" --captcha-solve-mode "$CAPTCHA_SOLVE_MODE"
  fi

  case "${MANAGED:-0}" in
    1|true|yes)
      if [ -z "${CONTROL_URL:-}" ] || [ -z "${NODE_TOKEN:-}" ]; then
        echo "MANAGED=1 needs both CONTROL_URL and NODE_TOKEN" >&2
        exit 2
      fi
      set -- "$@" --managed --control-url "$CONTROL_URL" --node-token "$NODE_TOKEN"
      ;;
  esac
fi

case "${DEBUG:-0}" in
  1|true|yes) set -- "$@" --debug ;;
esac

if [ "$role" = exit-node ] && [ "$mode" != "proxy" ]; then
  echo "[entrypoint] dropping outbound TCP RSTs inside the container netns"
  if ! iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP; then
    echo "[entrypoint] WARNING: iptables failed (missing NET_ADMIN?); kernel RSTs will kill tunnel connections" >&2
  fi
else
  echo "[entrypoint] proxy mode: no raw socket and no RST rule needed"
fi

echo "[entrypoint] exec: openflux $*"
exec openflux "$@"
