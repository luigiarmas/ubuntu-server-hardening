# ubuntu-server-hardening

Rol de Ansible (`cis_hardening`) que aplica y **verifica** una selección de controles del
**CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0** (perfil Level 1 Server, con algunos Level 2
adoptados por motivos concretos). Pensado para servidores pequeños on-premise y laboratorio,
con soporte para Rocky Linux en desarrollo.

> El benchmark de CIS no se incluye ni se reproduce: su licencia no lo permite. La matriz usa
> descripciones propias de cada control.

## Qué hace

- Selección de **40 controles** priorizados, con la decisión y la justificación de cada uno en
  [`docs/controls-matrix.md`](docs/controls-matrix.md) (APLICAR, EXCEPCIÓN, L2 ADOPTADO, etc.).
- **Estado actual: 17 de 40 aplicados y verificados** en un servidor Ubuntu 26.04.
- Las excepciones y adopciones de cada servidor son **variables** (`group_vars`), nunca tareas borradas.

| Área | Controles | Cómo |
|---|---|---|
| Particiones | 1.1.2.1.1, 1.1.2.4.1, 1.1.2.7.1 | Auditoría con `assert` sobre los facts de montaje (primera tarea: si falla, no se cambia nada) |
| `/tmp` | 1.1.2.1.2–4 | `nodev`, `nosuid`, `noexec` en `fstab` y remontaje; APT extrae los scripts de debconf fuera de `/tmp` |
| Repositorios y parches | 1.2.1.11, 1.2.2.1 | Fuentes APT por https (deb822); actualización opcional y aviso de reinicio |
| Arranque | 1.4.1, 1.4.2 | Superusuario de GRUB con hash PBKDF2 desde un vault; la entrada principal arranca sin intervención (`--unrestricted`); `grub.cfg` en 0600 |
| SSH | 5.1.9, 5.1.10, 5.1.14, 5.1.18, 5.1.21, 5.1.22 | Drop-in validado con `sshd -t`; intercambio de claves post-cuántico primero |
| sudo | 5.2.4 | Auditoría de reglas `NOPASSWD` (no borra reglas: informa) |
| PAM | 5.3.3.1.1–2 | Bloqueo temporal tras intentos fallidos (`pam_faillock`) con perfiles de `pam-auth-update` |

## Requisitos

- Nodo de control con Ansible (probado con `ansible-core` en un venv) y `ansible-lint`.
- Destino: Ubuntu Server 26.04 (Rocky Linux 9: en desarrollo).
- Un **vault** con el hash de la contraseña de GRUB (salida de `grub-mkpasswd-pbkdf2`):

```yaml
# group_vars/<grupo>/vars.yml
cis_hardening_grub_password_hash: "{{ vault_grub_password_hash }}"
```

## Uso

```bash
cp inventory.example.ini inventory.ini        # completar con datos reales (está en .gitignore)
ansible-playbook -i inventory.ini hardening.yml --check --diff --ask-vault-pass   # simular
ansible-playbook -i inventory.ini hardening.yml --diff --ask-vault-pass           # aplicar
```

Por sección del benchmark: `--tags section1` o `--tags section5`.

## Variables principales

| Variable | Por defecto | Para qué |
|---|---|---|
| `cis_hardening_grub_password_hash` | — (obligatoria) | Hash PBKDF2 de GRUB, desde un vault |
| `cis_hardening_grub_superuser` | `grubadmin` | Superusuario de GRUB (no es un usuario de Linux) |
| `cis_hardening_separate_partitions` | `[/tmp]` | Puntos de montaje que deben tener partición propia (agregar los L2 adoptados) |
| `cis_hardening_tmp_mount_options` | `defaults,nodev,nosuid,noexec` | Opciones de `/tmp` |
| `cis_hardening_apt_upgrade` | `false` | Instalar actualizaciones pendientes (en producción, en una ventana acordada) |
| `cis_hardening_ssh_max_auth_tries` | `4` | Intentos de autenticación por conexión SSH |
| `cis_hardening_faillock_deny` / `_unlock_time` | `5` / `900` | Intentos fallidos antes del bloqueo y segundos de bloqueo |

El resto está documentado en [`roles/cis_hardening/defaults/main.yml`](roles/cis_hardening/defaults/main.yml).

## Cómo se verificó

Cada control pasó por el mismo ciclo antes de publicarse:

1. `ansible-lint` con el perfil **production**.
2. Simulación con `--check --diff`.
3. Ejecución real y verificación del **efecto**, no solo de la configuración (por ejemplo: un
   binario en `/tmp` da `Permission denied`; `sshd -T` muestra los valores efectivos; un bloqueo
   real de `faillock` y su desbloqueo).
4. Segunda ejecución con `changed=0` (idempotencia).
5. **Prueba negativa** en las auditorías: se fuerza el fallo y se comprueba que el rol lo detecta.
6. Reinicio del servidor para confirmar que arranca solo con la configuración aplicada.

Las tareas que manejan secretos usan `no_log: true`.

## Licencia

MIT. Ver [`LICENSE`](LICENSE).
