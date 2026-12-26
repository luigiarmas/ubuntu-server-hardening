# Matriz de controles CIS — Ubuntu Server 26.04

**Referencia:** CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0 (26/08/2026).
El benchmark es propiedad del Center for Internet Security y no se reproduce aquí. Se descarga gratis, para uso no comercial, desde https://www.cisecurity.org/benchmark/ubuntu_linux

**Autor:** Luigi Armas · **Fecha:** noviembre de 2026 · **Estado:** decisiones tomadas; implementación en curso

---

## 1. Objetivo

Seleccionar, justificar y priorizar **40 controles** del CIS Benchmark para un servidor de aplicaciones Ubuntu Server 26.04 de una pyme, antes de implementarlos con Ansible.

El documento registra **por qué** se aplica, se exceptúa o se descarta cada control. Un benchmark no se aplica a ciegas: cada control se contrasta con lo que el servidor tiene que hacer.

## 2. Contexto del servidor

| Elemento | Descripción |
|---|---|
| Servidor objetivo | Equipo físico, Ubuntu Server 26.04 LTS, en producción para una aplicación web y un CRM |
| Servicios previstos | Docker (contenedores de la aplicación), SSH, VPN de malla (Tailscale), respaldos a un disco USB externo |
| Administración | Por SSH con llave, a través de la VPN; configuración con Ansible desde un nodo de control (Rocky Linux 9) |
| Particularidades | `sudo` es **sudo-rs** (por defecto desde Ubuntu 25.10); el disco de respaldo solo puede conectarse por USB |

## 3. Método

1. **Perfil base: Level 1 Server.** Los controles Level 2 quedan fuera de perfil, salvo que se **adopten** por una razón concreta del servidor.
2. Para cada control dudoso se leyó su **Impact** y se contrastó con los servicios previstos.
3. Se verificó el estado real del servidor **sin modificarlo** (disco, red, servicios, AppArmor, SSH, firewall, permisos).
4. Las decisiones que dependen entre sí se marcan en la columna **Depende de**: si una cambia, se revisan las otras.
5. Las excepciones se documentan con motivo, riesgo aceptado, control compensatorio y fecha de revisión.

**Decisiones posibles:** `APLICAR` · `EXCEPCIÓN` · `L2 ADOPTADO` · `FUERA DE PERFIL` · `NO APLICA` · `REVISAR <etapa>`

**Prioridad:** P1 = reduce una exposición existente o un riesgo alto · P2 = defensa en profundidad · P3 = estructura del sistema (se aplica al reinstalar; la prioridad mide riesgo, no orden de ejecución).

## 4. Los 40 controles seleccionados

| # | ID | Control | Perfil | Decisión | Prio. | Depende de | Justificación |
|:---:|---|---|:---:|---|:---:|---|---|
| 1 | 2.1.23 | Solo servicios aprobados escuchando en la red | L1 | APLICAR | P1 | — | El diagnóstico encontró un servicio web olvidado escuchando en todas las interfaces |
| 2 | 2.1.19 | Sin servidor web instalado en el anfitrión | L1 | APLICAR · REVISAR (Docker) | P1 | 2.1.23 | La web irá en contenedores; si se necesita un proxy en el anfitrión, pasa a excepción |
| 3 | 4.1.1 | Firewall UFW instalado | L1 | APLICAR | P1 | — | Firewall del anfitrión |
| 4 | 4.1.2 | Servicio UFW activo | L1 | APLICAR | P1 | 4.1.1 | — |
| 5 | 4.1.3 | Tráfico entrante denegado por defecto | L1 | APLICAR | P1 | 4.1.2 | SSH permitido solo por la interfaz de la VPN |
| 6 | 4.1.5 | Tráfico reenviado denegado por defecto | L1 | APLICAR | P1 | 3.3.1.1 | Docker publica puertos por fuera de UFW: se controla con la cadena DOCKER-USER |
| 7 | 5.1.22 | SSH: sin inicio de sesión de root | L1 | APLICAR | P1 | — | La administración se hace con un usuario y sudo |
| 8 | 5.1.21 | SSH: sin contraseñas vacías | L1 | APLICAR | P1 | — | Además, la autenticación por contraseña está desactivada (medida propia) |
| 9 | 5.1.18 | SSH: máximo de intentos de autenticación por conexión | L1 | APLICAR | P1 | — | Estaba en 6; el control pide 4 o menos |
| 10 | 5.1.9 | SSH: desactivar el reenvío (túneles, agente, X11) | L1 | APLICAR · EXCEPCIÓN en el nodo de control | P1 | — | Ver excepción E3 |
| 11 | 5.1.10 | SSH: sin autenticación GSSAPI | L1 | APLICAR | P1 | — | No se usa Kerberos |
| 12 | 5.1.14 | SSH: intercambio de claves post-cuántico | L1 | APLICAR | P1 | — | Servidor: mlkem768x25519 y sntrup761x25519 (con sus dos nombres) y curve25519 como respaldo. Verificado con `ssh -v`: el algoritmo lo elige el **cliente**. OpenSSH para Windows 9.5 no trae algoritmos post-cuánticos (negocia curve25519). En Rocky, la crypto-policy DEFAULT los quita: se fijan en `~/.ssh/config` del nodo de control |
| 13 | 3.1.2 | Sin interfaces inalámbricas | L1 | APLICAR | P1 | — | El servidor funciona por cable; se elimina también la contraseña Wi-Fi guardada |
| 14 | 1.2.2.1 | Actualizaciones de seguridad aplicadas | L1 | APLICAR | P1 | 1.2.1.11 | `apt full-upgrade` bajo demanda (`cis_hardening_apt_upgrade`, `false` por defecto) y aviso si hace falta reiniciar; el reinicio se programa a mano. `unattended-upgrades` aún no lo gestiona el rol |
| 15 | 1.2.1.11 | Repositorios por https | L1 | APLICAR | P1 | — | El espejo local no ofrece https: se usa el espejo principal (se cambia velocidad por seguridad del transporte) |
| 16 | 1.4.1 | Contraseña del gestor de arranque | L1 | APLICAR | P1 | — | La entrada principal arranca sin intervención (`--unrestricted`); editar el menú, el submenú avanzado (recovery) y UEFI exige al superusuario de GRUB. El hash PBKDF2 vive en un vault, fuera del repo |
| 17 | 1.4.2 | Permisos de la configuración del gestor de arranque | L1 | APLICAR | P1 | 1.4.1 | `update-grub` conserva los permisos de `grub.cfg` (escribe con `cat >`); la tarea corrige cualquier deriva |
| 18 | 5.2.3 | Archivo de log propio de sudo | L1 | EXCEPCIÓN | P1 | 6.2.3.1, 6.2.3.2 | Ver excepción E1 |
| 19 | 5.2.4 | Contraseña obligatoria para escalar privilegios | **L2** | L2 ADOPTADO | P1 | — | Robar la llave SSH no debe dar root por sí solo; sostiene el bloqueo por intentos fallidos |
| 20 | 5.3.3.1.1 | Bloqueo tras intentos fallidos de contraseña | L1 | APLICAR | P1 | 5.2.4 | Afecta a sudo, no al acceso SSH con llave |
| 21 | 5.3.3.1.2 | Duración del bloqueo | L1 | APLICAR | P1 | 5.3.3.1.1 | Temporal, nunca permanente, para no quedarse sin administración |
| 22 | 2.4.1.9 | Acceso restringido a `crontab` | L1 | APLICAR | P1 | — | Solo root; las tareas del sistema se gestionan como archivos en `/etc/cron.d/` |
| 23 | 1.3.1.2 | AppArmor habilitado | L1 | APLICAR | P2 | — | Control de acceso obligatorio por programa |
| 24 | 1.3.1.4 | Restringir procesos sin perfil de AppArmor | L1 | APLICAR | P2 | 1.3.1.2 | Ya cumple de fábrica; se asegura que se mantenga |
| 25 | 1.5.3 | Restricción de `ptrace` | L1 | APLICAR | P2 | — | Evita que un proceso inspeccione la memoria de otro |
| 26 | 1.5.4 | Sin volcados de memoria de programas SUID | L1 | APLICAR | P2 | — | Un volcado puede contener contraseñas o llaves |
| 27 | 1.5.9 | Aleatorización del espacio de direcciones (ASLR) | L1 | APLICAR | P2 | — | — |
| 28 | 3.3.1.1 | Reenvío de paquetes IPv4 desactivado | L1 | APLICAR · EXCEPCIÓN al instalar Docker | P2 | 4.1.5 | Ver excepción E4 |
| 29 | 3.3.2.7 | No aceptar anuncios de router IPv6 | L1 | APLICAR | P2 | — | Se mantiene la pila IPv6 sin dirección global: el acceso es por la VPN |
| 30 | 1.1.1.10 | Almacenamiento USB | L1 | EXCEPCIÓN | P2 | — | Ver excepción E2 |
| 31 | 6.2.1.1 | auditd instalado | **L2** | L2 ADOPTADO | P2 | — | Compensa la excepción E1 y es la base del monitoreo futuro |
| 32 | 6.2.1.2 | auditd habilitado | **L2** | L2 ADOPTADO | P2 | 6.2.1.1 | — |
| 33 | 6.2.3.1 | Registrar cambios en sudoers | **L2** | L2 ADOPTADO | P2 | 6.2.1.2 | — |
| 34 | 6.2.3.2 | Registrar acciones ejecutadas como otro usuario | **L2** | L2 ADOPTADO | P2 | 6.2.1.2 | — |
| 35 | 6.3.1 | Herramienta de integridad de archivos (AIDE) | L1 | APLICAR | P2 | — | Base de datos copiada fuera del servidor |
| 36 | 6.3.2 | Chequeo de integridad periódico | L1 | APLICAR | P2 | 6.3.1 | Los cambios se contrastan con las actualizaciones antes de aceptarlos |
| 37 | 1.1.2.1.1 | `/tmp` en una partición propia | L1 | APLICAR | P3 | — | Volumen LVM propio. El rol lo audita (`cis_hardening_separate_partitions`, por defecto solo `/tmp`) |
| 38 | 1.1.2.1.4 | `/tmp` sin ejecución (`noexec`) | L1 | APLICAR | P3 | 1.1.2.1.1 | Frena binarios descargados, no intérpretes (probado). APT extrae los scripts de debconf en `/var/cache/apt/tmp` (root 0700), probado con `tzdata`. Se aplican también `nodev` y `nosuid` (1.1.2.1.2–3, sin impacto) |
| 39 | 1.1.2.4.1 | `/var` en una partición propia | **L2** | L2 ADOPTADO | P3 | — | Docker guarda sus datos en `/var`: si se llena, no debe llenar el sistema. Auditado por el rol cuando el servidor lo adopta en `group_vars` |
| 40 | 1.1.2.7.1 | `/var/log/audit` en una partición propia | **L2** | L2 ADOPTADO | P3 | 6.2.1.1 | Garantiza que la auditoría siga escribiendo aunque otro servicio llene el disco. Auditado por el rol cuando el servidor lo adopta en `group_vars` |

**Resumen:** 33 controles Level 1 y 7 Level 2 adoptados. 2 excepciones totales (E1, E2) y 2 parciales (E3, E4).

## 5. Excepciones

| | Control | Motivo | Riesgo aceptado | Control compensatorio | Revisión |
|---|---|---|---|---|---|
| **E1** | 5.2.3 Log propio de sudo | sudo-rs no admite la opción `logfile` (`visudo` la rechaza) | No hay un archivo exclusivo para el uso de sudo | sudo-rs registra en el journal; reglas de auditd 6.2.3.1 y 6.2.3.2; retención y envío de logs | Cuando sudo-rs soporte la opción |
| **E2** | 1.1.1.10 Almacenamiento USB | El disco de respaldo solo puede conectarse por USB | Cualquier dispositivo USB podría montarse | USBGuard: solo se autorizan el disco de respaldo y el teclado, por identificador y número de serie | Si el respaldo pasa a otro medio |
| **E3** | 5.1.9 Reenvío SSH (solo en el nodo de control) | El editor remoto (VS Code Remote-SSH) necesita reenvío local de puertos | Un usuario podría abrir túneles desde su equipo hacia el nodo | Solo para un usuario, solo reenvío local; agente y X11 siguen desactivados | Si cambia la herramienta de edición |
| **E4** | 3.3.1.1 Reenvío IPv4 (desde la instalación de Docker) | La red de Docker necesita reenvío para que los contenedores tengan salida | El servidor reenvía tráfico IPv4 entre interfaces | Política DROP en el reenvío y reglas en la cadena DOCKER-USER; el reenvío IPv6 sigue desactivado | Al instalar Docker y si el servidor pasa a enrutar tráfico de la VPN |

En Ansible, cada excepción es una **variable por grupo de servidores**, no una tarea borrada: el control sigue aplicándose donde no hay excepción.

## 6. Decisiones fuera de los 40

| ID | Control | Perfil | Decisión | Motivo |
|---|---|:---:|---|---|
| 1.1.1.6 | Módulo `overlay` | L2 | FUERA DE PERFIL | Docker lo necesita |
| 1.1.1.7 | Módulo `squashfs` | L2 | FUERA DE PERFIL | Los paquetes snap lo necesitan |
| 1.3.1.3 | Todos los perfiles de AppArmor en modo forzado | L2 | FUERA DE PERFIL | Ningún servicio en uso tiene su perfil en modo de aprendizaje; Docker ya fuerza el suyo |
| 6.2.2.3 | Detener el sistema si se llenan los logs de auditoría | L2 | FUERA DE PERFIL | Se prioriza la disponibilidad: avisos de poco espacio, archivado y partición propia |
| 1.1.1.1–9 | Otros módulos de sistemas de archivos sin uso | L1 | APLICAR (fuera de los 40) | Misma técnica que 1.1.1.10; se implementan en lote |
| 1.1.2.6.1 | `/var/log` en partición propia | L2 | L2 ADOPTADO (fuera de los 40) | Separa los logs de los datos de Docker. Auditado por el rol cuando el servidor lo adopta |
| 3.1.1 | Estado de IPv6 (Manual) | L1 | APLICAR (fuera de los 40) | Decidido junto con 3.3.2.7 |
| 3.3.2.1–2 | Reenvío IPv6 | L1 | APLICAR (fuera de los 40) | Docker no usa IPv6 en esta configuración |
| 2.1.13 | Servicio de rsync | L1 | APLICAR (fuera de los 40) | Se conserva el programa para respaldos por SSH; el servicio se enmascara |
| 5.4.1.1 | Expiración de contraseñas | L1 | APLICAR (fuera de los 40) | Período largo; con la contraseña vencida, la automatización pierde el acceso |
| 6.1.x, 7.x | Registro del sistema y permisos de archivos de cuentas | L1 | APLICAR (fuera de los 40) | Los permisos de cuentas ya cumplen de fábrica |

**Medida propia, fuera del benchmark:** autenticación SSH por contraseña desactivada. La versión 1.0.0 para 26.04 no la incluye como control.

## 7. Lecciones del análisis

- **Los controles se cruzan entre sí.** Dejar fuera la detención por logs llenos obligó a justificar de nuevo la partición de auditoría; adoptar auditd sostiene la excepción del log de sudo.
- **Verificar el efecto, no solo la configuración.** Un escáner que solo busca la línea de `logfile` en sudoers marcaría "cumple" aunque sudo-rs la ignore.
- **Un firewall activo no significa un puerto cerrado.** Una regla heredada y la forma en que Docker publica puertos pueden dejar servicios expuestos.
- **Endurecer el servidor exige mirar a los clientes.** Exigir solo el algoritmo post-cuántico más nuevo habría bloqueado a un cliente OpenSSH 9.5.

## 8. Siguientes pasos

1. Reinstalar el servidor con el particionado de los controles 37–40.
2. Implementar los controles en un rol de Ansible, en este repositorio.
3. Verificar antes y después con Lynis y OpenSCAP.
4. Aplicar el mismo rol en Rocky Linux 9 para demostrar que funciona en varias distribuciones.
