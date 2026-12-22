#!/bin/sh
# Stands in for git-remote-https, the only part of git that uses the network.
# It hands over the local repository in $STAND_IN/served and notes each address.
unset GIT_DIR
printf '%s\n' "$2" >> "$STAND_IN/asked"
if test -e "$STAND_IN/hang"; then
  sleep 1000 &
  printf '%s\n%s\n' "$$" "$!" > "$STAND_IN/running.new"
  mv "$STAND_IN/running.new" "$STAND_IN/running"
  wait
fi
if test -e "$STAND_IN/answer"; then
  cat "$STAND_IN/answer" >&2
  exit 128
fi
while read -r line; do
  case "$line" in
    capabilities) printf 'connect\n\n' ;;
    "connect git-upload-pack") printf '\n'; exec git-upload-pack "$STAND_IN/served" ;;
    *) exit 1 ;;
  esac
done
