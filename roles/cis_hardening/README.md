# cis_hardening

Rol que aplica y verifica controles del CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0
(Level 1 Server, con Level 2 adoptados por servidor).

- Uso, requisitos, variables y método de verificación: [README del repositorio](../../README.md).
- Decisión y justificación de cada control: [matriz de controles](../../docs/controls-matrix.md).
- Variables y sus valores por defecto: [`defaults/main.yml`](defaults/main.yml).

Variable obligatoria: `cis_hardening_grub_password_hash` (hash PBKDF2 de GRUB, desde un vault).

Licencia: MIT.
