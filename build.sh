#!/usr/bin/env bash
set -o errexit

npm ci
npm run build
pip install --no-cache-dir -r requirements.txt
python manage.py collectstatic --noinput --ignore="src/*" --settings=config.settings.prod
