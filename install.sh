#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${VD_URL:-https://CHANGE.ME/vd}"
BIN=/usr/local/bin/vpn-doctor
CFG=/etc/vpn-doctor.json

die() { echo "ОШИБКА: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "нужен root (добавь sudo перед bash)"

MODE="${1:-}"; [ -n "$MODE" ] || die "не задан режим: ru | exit | update | remove"
shift || true

need=()
command -v python3 >/dev/null || need+=(python3)
command -v ss      >/dev/null || need+=(iproute2)
command -v ping    >/dev/null || need+=(iputils-ping)
command -v curl    >/dev/null || need+=(curl)
if [ ${#need[@]} -gt 0 ]; then
  echo "ставлю: ${need[*]}"
  (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}") \
    || echo "! не смог поставить ${need[*]} — часть проверок будет пропущена" >&2
fi

SRC="${BASH_SOURCE[0]:-}"
LOCAL=""
if [ -n "$SRC" ] && [ -f "$SRC" ]; then
  d="$(cd "$(dirname "$SRC")" && pwd)"
  [ -f "$d/vpn-doctor.py" ] && LOCAL="$d/vpn-doctor.py"
fi

fetch() {
  local tmp; tmp="$(mktemp)"
  if [ -n "$LOCAL" ]; then
    cp "$LOCAL" "$tmp"; echo "беру локальный файл: $LOCAL"
  else
    curl -fsSL --retry 3 "$BASE_URL/vpn-doctor.py" -o "$tmp" || die "не скачался $BASE_URL/vpn-doctor.py"
  fi
  python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$tmp" \
    || die "скачанный файл не похож на Python-скрипт"
  install -m 0755 "$tmp" "$BIN"; rm -f "$tmp"
  echo "скрипт: $BIN ($("$BIN" --help >/dev/null 2>&1 && echo ok || echo 'не запускается'))"
}

case "$MODE" in
  update)
    fetch
    if systemctl is-enabled vpn-doctor >/dev/null 2>&1; then
      systemctl restart vpn-doctor && echo "сервис перезапущен"
    fi
    exit 0 ;;
  remove)
    [ -x "$BIN" ] && "$BIN" uninstall || true
    echo "конфиг и данные оставлены: $CFG, /var/lib/vpn-doctor (удали руками, если не нужны)"
    exit 0 ;;
  ru|exit) ;;
  *) die "неизвестный режим '$MODE' (ru | exit | update | remove)" ;;
esac

PEERS=()
while [ $# -gt 0 ] && [[ "$1" != --* ]]; do PEERS+=("$1"); shift; done
[ ${#PEERS[@]} -gt 0 ] || die "укажи IP соседней ноды: ... | bash -s -- $MODE <IP> [опции]"

BLOB_PORT=8099
args=("$@")
for i in "${!args[@]}"; do
  [ "${args[$i]}" = "--blob-port" ] && BLOB_PORT="${args[$((i+1))]:-8099}"
done

fetch

[ -f "$CFG" ] && cp -f "$CFG" "$CFG.bak" && echo "старый конфиг сохранён: $CFG.bak"
peer_args=(); for p in "${PEERS[@]}"; do peer_args+=(--peer "$p"); done
"$BIN" init --role "$MODE" "${peer_args[@]}" "$@" --force

if [ "$MODE" = exit ] && [ "$BLOB_PORT" != 0 ]; then
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    for p in "${PEERS[@]}"; do ufw allow from "$p" to any port "$BLOB_PORT" proto tcp >/dev/null && echo "ufw: $p -> :$BLOB_PORT открыт"; done
  else
    echo "ufw не активен: если есть другой фаервол (iptables / Hetzner Cloud Firewall) — открой TCP $BLOB_PORT для ${PEERS[*]}"
  fi
fi

"$BIN" install

cat <<EOF

Готово. Дальше:
  vpn-doctor quick                 # экспресс-проверка прямо сейчас (~1 мин)
  vpn-doctor report --since 24h    # отчёт по накопленным данным (можно 6h / 14d)
  systemctl status vpn-doctor      # сборщик
EOF
