
#!/usr/bin/env bash
set -o errexit

npm ci
npm run build

# Remove optional debugging source map references from vendor JS.
python - <<'PY'
from pathlib import Path
import re

for path in Path("static/vendor").glob("*.js"):
    content = path.read_text(encoding="utf-8")
    cleaned = re.sub(
        r"(?m)^[ \t]*//[#@]\s*sourceMappingURL=[^\r\n]*",
        "",
        content,
    )
    cleaned = re.sub(
        r"/\*[#@]\s*sourceMappingURL=.*?\*/",
        "",
        cleaned,
        flags=re.DOTALL,
    )
    if cleaned != content:
        path.write_text(cleaned, encoding="utf-8")
        print(f"Removed source map reference: {path}")
PY

pip install --no-cache-dir -r requirements.txt

python manage.py collectstatic --noinput --ignore="src/*" --settings=config.settings.prod
