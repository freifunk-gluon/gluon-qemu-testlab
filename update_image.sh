#!/bin/sh
# Download a Gluon x86-64 factory image (plain or gzipped) to ./image.img.
set -e

url="${1:?usage: $0 IMAGE_URL}"

case "$url" in
*.gz)
	curl -fsSL "$url" | gzip -dc > image.img
	;;
*)
	curl -fsSL "$url" -o image.img
	;;
esac
