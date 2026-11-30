#!/bin/sh
# html-hub(서버·백업·감시)와 터널을 로그인 없이 시작하게 LaunchAgent 에서 LaunchDaemon 으로 옮긴다.
# FileVault 를 켠 채, 재부팅 뒤 SSH 로 디스크 잠금만 풀면 화면 로그인 없이 사이트가 살아난다 (macOS 26 이상).
#
# 실행:      sudo ./scripts/install-daemons.sh           (터널이 몇 초 끊긴다. 확인에 실패하면 스스로 되돌린다)
# 되돌리기:  sudo ./scripts/install-daemons.sh uninstall
# 미리 보기: DRY_RUN=1 ./scripts/install-daemons.sh      (권한 없이 만들 파일만 보여 준다)
set -eu
LABELS="dev.eunseong.html-hub com.macmini.cloudflared dev.eunseong.html-hub-backup dev.eunseong.html-hub-watch"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
DAEMONS=/Library/LaunchDaemons

if [ "${DRY_RUN:-}" = 1 ]; then
  USER_NAME="$(id -un)"
else
  if [ "$(id -u)" != 0 ] || [ -z "${SUDO_USER:-}" ] || [ "$SUDO_USER" = root ]; then
    echo "내 계정에서 sudo 로 실행한다: sudo ./scripts/install-daemons.sh" >&2
    exit 1
  fi
  USER_NAME="$SUDO_USER"
fi
HOME_DIR="$(dscl . -read "/Users/$USER_NAME" NFSHomeDirectory | awk '{print $2}')"
USER_ID="$(id -u "$USER_NAME")"
AGENTS="$HOME_DIR/Library/LaunchAgents"
# 원본은 지우지 않고 옮긴다. 남겨 두면 다음 화면 로그인 때 같은 서비스가 한 벌 더 뜬다.
OLD="$HOME_DIR/Library/LaunchAgents.disabled"
TMP="$(mktemp -d)"

source_of() {
  if [ -f "$AGENTS/$1.plist" ]; then echo "$AGENTS/$1.plist"
  elif [ -f "$OLD/$1.plist" ]; then echo "$OLD/$1.plist"
  else echo "원본 plist 가 없다: $1" >&2; return 1
  fi
}

# 데몬은 root 가 띄우므로 누구로 돌지와 HOME·PATH 를 적어 준다. 나머지는 원본 그대로다.
make_daemon() {
  cp "$1" "$2"
  plutil -replace UserName -string "$USER_NAME" "$2"
  plutil -replace EnvironmentVariables -json \
    "{\"HOME\":\"$HOME_DIR\",\"USER\":\"$USER_NAME\",\"PATH\":\"/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin\"}" "$2"
  plutil -lint -s "$2"
}

load() { # 도메인 파일 — 방금 내린 서비스가 정리되는 동안에는 실패할 수 있어 몇 번 다시 한다.
  for _ in 1 2 3 4 5; do
    launchctl bootstrap "$1" "$2" 2>/dev/null && return 0
    sleep 2
  done
  launchctl bootstrap "$1" "$2"
}

uninstall() {
  for l in $LABELS; do
    launchctl bootout "system/$l" 2>/dev/null || true
    rm -f "$DAEMONS/$l.plist"
    [ -f "$OLD/$l.plist" ] && mv "$OLD/$l.plist" "$AGENTS/$l.plist"
    if [ -f "$AGENTS/$l.plist" ]; then
      launchctl bootout "gui/$USER_ID/$l" 2>/dev/null || true
      load "gui/$USER_ID" "$AGENTS/$l.plist" || echo "화면 로그인 때 시작한다: $l" >&2
    fi
  done
}

answers() { # 주소 — 30초 안에 ok 가 오는가
  for _ in $(seq 1 15); do
    [ "$(curl -s -m 5 "$1" || true)" = ok ] && return 0
    sleep 2
  done
  echo "응답 없음: $1" >&2
  return 1
}

if [ "${1:-}" = uninstall ]; then
  uninstall
  echo "LaunchAgent 로 되돌렸다"
  exit 0
fi

# 하나라도 못 만들면 아무것도 바꾸지 않는다.
for l in $LABELS; do
  src="$(source_of "$l")"
  make_daemon "$src" "$TMP/$l.plist"
done

if [ "${DRY_RUN:-}" = 1 ]; then
  for l in $LABELS; do echo "== $DAEMONS/$l.plist"; plutil -p "$TMP/$l.plist"; done
  rm -rf "$TMP"
  exit 0
fi

trap 'rc=$?; rm -rf "$TMP"; if [ "$rc" != 0 ]; then echo "실패해서 되돌린다" >&2; set +e; uninstall; fi' EXIT
mkdir -p "$OLD"
chown "$USER_NAME" "$OLD"
for l in $LABELS; do
  src="$(source_of "$l")"
  [ "$src" = "$OLD/$l.plist" ] || mv "$src" "$OLD/$l.plist"
  launchctl bootout "gui/$USER_ID/$l" 2>/dev/null || true
  launchctl bootout "system/$l" 2>/dev/null || true
  install -o root -g wheel -m 644 "$TMP/$l.plist" "$DAEMONS/$l.plist"
  load system "$DAEMONS/$l.plist"
done

env_of() { sed -n "s/^$1=//p" "$REPO/.env" | tr -d '"'; }
answers "http://$(env_of BIND_ADDR)/healthz"
answers "$(env_of BASE_URL)/healthz"
echo "완료: 네 서비스가 시스템 데몬으로 돌고, 로컬·공개 /healthz 가 ok 다. 원본은 $OLD 에 있다."
