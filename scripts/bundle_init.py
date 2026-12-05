#!/usr/bin/env python3
"""Embed the audited Python source so tcpfit remains a single-file install."""
from pathlib import Path
import sys
root = Path(__file__).resolve().parents[1]
source = (root / 'scripts/vps_init.py').read_text()
# SOURCE is needed for an independent rollback copy, not a dependency on the install.
payload = 'SOURCE = ' + repr(source) + '\n' + source
begin = '# BEGIN GENERATED VPS INIT\n'
end = '# END GENERATED VPS INIT\n'
block = begin + '''cmd_init(){
  command -v python3 >/dev/null || die "tcpfit init 需要 python3 (apt-get install -y python3)"
  python3 - "$@" <<'TCPFIT_INIT_PY'
''' + payload + "TCPFIT_INIT_PY\n}\n" + end
path = root / 'tcpfit.sh'
text = path.read_text()
if begin in text:
    a, tail = text.split(begin, 1)
    _, b = tail.split(end, 1)
    result = a + block + b
else:
    marker = '# ── 入口 '
    index = text.index(marker)
    result = text[:index] + block + '\n' + text[index:]
if '--check' in sys.argv:
    if text != result:
        sys.exit('tcpfit.sh 的 init 嵌入内容过期，请运行 python3 scripts/bundle_init.py')
else:
    path.write_text(result)
