#!/usr/bin/env python3
"""Inspect encoded release DEX, without pretending disassembly is ART verification.
Dependency: androguard==4.1.3. Report offsets in DEX code units, as ART does.
"""
import hashlib
import sys
import zipfile
from pathlib import Path
from loguru import logger
logger.remove()
from androguard.core.dex import DEX

apk = Path(sys.argv[1])
label = sys.argv[2]
out = Path('app/build/reports/art')
out.mkdir(parents=True, exist_ok=True)
summary = [f'{label}: APK sha256={hashlib.sha256(apk.read_bytes()).hexdigest()}']
found = False
with zipfile.ZipFile(apk) as z:
    for name in z.namelist():
        if not (name.startswith('classes') and name.endswith('.dex')):
            continue
        dex = DEX(z.read(name))
        for cls in dex.get_classes():
            if cls.get_name() != 'Lcom/arena/vpn/service/ArenaVpnService;':
                continue
            found = True
            for method in cls.get_methods():
                desc = method.get_descriptor().replace(' ', '')
                original_signature = desc.startswith('(JLjava/lang/String;Lcom/arena/vpn/model/CoreEngineMode;ZZ')
                # `internal` funs are mangled with a `$module` suffix in the DEX, so the name
                # comparison must be a prefix match (same reason as ReleaseVerifier, BUG-2026-249).
                if not original_signature and not method.get_name().startswith('runPreparedTunnelCascade'):
                    continue
                code = method.get_code()
                if code is None:
                    continue
                summary.append(f'{name} {method.get_name()}{desc}: registers={code.get_registers_size()}, code_units={code.get_insns_size()}')
                lines = []
                for offset, insn in method.get_instructions_idx():
                    line = f'0x{offset // 2:04x}: {insn.get_name()} {insn.get_output()}'
                    lines.append(line)
                    if abs(offset // 2 - 0x63DE) <= 18:
                        summary.append(line)
                (out / f'{label}-{method.get_name()}.dex.txt').write_text('\n'.join(lines))
if not found:
    raise SystemExit('Service class missing from APK')
text = '\n'.join(summary)
(out / f'{label}-dex-summary.txt').write_text(text)
print(text)
encoded = text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
print(f'::notice title=Encoded DEX inspection {label}::{encoded}')
