#!/usr/bin/env bash
# Установка config-guard на Linux-ВМ (Ubuntu/Debian, systemd).
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Запустите установку через sudo: sudo bash deploy/install.sh" >&2
  exit 1
fi

APP_DIR="/opt/config-guard"
ETC_DIR="/etc/config-guard"
DATA_ROOT="/srv/config-guard/configs"
STATE_DIR="/var/lib/config-guard"
SERVICE_USER="configguard"
SERVICE_GROUP="configguard"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! id "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir "${STATE_DIR}" --create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

install -d -m 0750 -o root -g "${SERVICE_GROUP}" "${APP_DIR}"
if [[ "${SRC_DIR}" != "${APP_DIR}" ]]; then
  for item in pyproject.toml README.md .env.example .gitignore src config demo deploy docs tests; do
    if [[ -e "${SRC_DIR}/${item}" ]]; then
      cp -a "${SRC_DIR}/${item}" "${APP_DIR}/"
    fi
  done
fi

if ! "${APP_DIR}/.venv/bin/python" -m pip --version >/dev/null 2>&1; then
  if ! python3 -c "import ensurepip" >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      echo "Устанавливается пакет python3-venv..."
      DEBIAN_FRONTEND=noninteractive apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv
    else
      echo "Не найден ensurepip. Установите пакет python3-venv для вашего дистрибутива." >&2
      exit 1
    fi
  fi
  rm -rf "${APP_DIR}/.venv"
  python3 -m venv "${APP_DIR}/.venv"
fi
"${APP_DIR}/.venv/bin/python" -m pip install --quiet --disable-pip-version-check -e "${APP_DIR}[dev]"

# Код принадлежит root, пользователь службы имеет только чтение и запуск.
chown -R root:"${SERVICE_GROUP}" "${APP_DIR}"
chmod -R u+rwX,g-w,g+rX,o-rwx "${APP_DIR}"

install -d -m 0750 -o root -g "${SERVICE_GROUP}" "${ETC_DIR}"
if [[ ! -f "${ETC_DIR}/config.yaml" ]]; then
  install -m 0640 -o root -g "${SERVICE_GROUP}" "${SRC_DIR}/config/config.yaml" "${ETC_DIR}/config.yaml"
else
  echo "Сохранена существующая конфигурация ${ETC_DIR}/config.yaml"
fi
if [[ ! -f "${ETC_DIR}/config-guard.env" ]]; then
  install -m 0640 -o root -g "${SERVICE_GROUP}" "${SRC_DIR}/deploy/config-guard.env.example" "${ETC_DIR}/config-guard.env"
  echo "Создан шаблон ${ETC_DIR}/config-guard.env - заполните токен и chat_id."
else
  echo "Сохранён существующий файл ${ETC_DIR}/config-guard.env"
fi

install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" "${STATE_DIR}"
install -d -m 0755 -o root -g root /srv/config-guard
if [[ ! -d "${DATA_ROOT}" ]]; then
  install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" "${DATA_ROOT}"
  for file in "${SRC_DIR}"/demo/configs/*; do
    install -m 0640 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" "${file}" "${DATA_ROOT}/$(basename "${file}")"
  done
  echo "Учебные конфигурации установлены в ${DATA_ROOT}"
else
  echo "Существующий каталог ${DATA_ROOT} сохранён без изменений"
fi

install -m 0644 -o root -g root "${APP_DIR}/deploy/config-guard.service" /etc/systemd/system/config-guard.service
systemctl daemon-reload

cat <<EOF

Установка завершена.
1. Заполните ${ETC_DIR}/config-guard.env (права 0640 root:${SERVICE_GROUP}).
2. Создайте эталон:
   sudo -u ${SERVICE_USER} ${APP_DIR}/.venv/bin/config-guard --config ${ETC_DIR}/config.yaml init
3. Запустите службу:
   sudo systemctl enable --now config-guard
4. Проверьте статус:
   sudo -u ${SERVICE_USER} ${APP_DIR}/.venv/bin/config-guard --config ${ETC_DIR}/config.yaml status --diff
EOF
