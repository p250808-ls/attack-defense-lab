# 資安攻防實證的 Codespaces 演練環境（只給 Codespace 用，不是練習目標的 Dockerfile）
FROM mcr.microsoft.com/devcontainers/python:1-3.12-bookworm
# 這個映像檔內建的 Yarn 套件來源簽章金鑰過期，會讓 Docker 裝不起來；練習用不到 Yarn，直接拿掉
RUN grep -l yarnpkg /etc/apt/sources.list.d/* 2>/dev/null | xargs -r rm -f
