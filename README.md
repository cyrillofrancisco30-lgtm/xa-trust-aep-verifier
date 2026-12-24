# XA-TRUST AEP Verifier (minimal public)

Verificador publico minimo do envelope logico AEP.
Extraido do repositorio privado xa-trust-verifier em 2026-12-24,
porque o workflow do arm-ttk nao consegue fazer checkout de repo privado
e porque o repo privado contem material que nao deve ser publico.

Baseline 0.1.2-logical sucede a 0.1.1-logical: os tres arquivos da
baseline derivaram apos a run 43709177738 e o generate passou a falhar
com FROZEN_BASELINE_IDENTITY_MISMATCH. A baseline antiga permanece
registrada no repositorio privado, sem alteracao.

Uso: pip install rfc8785 && python verify_aep.py generate
