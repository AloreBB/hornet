# Hornet hecho con Dicho

Las revisiones de Hornet en siete programas de Linux que suman 44 KB, sin bash, `jq`, Python ni el comando `docker`. Es una alternativa: no cambia nada del Hornet original y los dos pueden convivir.

Los escribió [Dicho](https://github.com/victalejo/dicho): una IA lee un contrato en español y escribe directamente los bytes del programa, y otra escribe las pruebas que tiene que pasar. **No hay código fuente que revisar.** Lo que hay es el contrato de cada programa, en [`contratos/`](contratos), y los límites con los que corre, en [`systemd/`](systemd) y [`apparmor/`](apparmor).

## Los programas

| Programa | Qué hace | Tamaño | Memoria máxima |
|---|---|---|---|
| `hornet-servicios` | Bases de datos expuestas, puertos nuevos, contenedores en reinicio o muertos, fail2ban | 4.699 bytes | 256 KB |
| `hornet-recursos` | Procesos sospechosos, CPU, RAM, disco, conexiones a puertos de minería | 6.352 bytes | 640 KB |
| `hornet-entradas` | Usuarios, llaves SSH y crontabs sin autorizar, accesos por SSH | 6.769 bytes | 1 MB |
| `hornet-archivos` | Programas en las carpetas temporales de los contenedores, binarios SUID | 6.138 bytes | 256 KB |
| `hornet` | Ver los problemas abiertos y permitir puertos, procesos y más | 4.797 bytes | 256 KB |
| `hornet-chat-sistema` | Servidor MCP: recursos, procesos, puertos, historial y SSH | 7.595 bytes | 384 KB |
| `hornet-chat-docker` | Servidor MCP: contenedores y sus registros, con las claves tapadas | 7.691 bytes | 256 KB |

Son para Linux x86-64. No ejecutan otros programas ni usan la red: leen `/proc`, `/sys`, `/etc/passwd`, `/var/log` y los archivos de Docker, y cada revisión escribe solo en su carpeta de `/var/lib/hornet`.

## Lo que todavía no hace

- No envía alertas: los avisos quedan en el registro de systemd. Para Telegram o ntfy sigue haciendo falta el Hornet original.
- No tiene asistente de instalación, `hornet update`, análisis con IA ni healthchecks.io.
- Se probó en un solo servidor.
- Un proceso ya permitido puede seguir saliendo en `hornet estado`.
- `container_logs` solo lee registros de Docker en formato `json-file`, el normal.
- Lee archivos internos de Docker (`config.v2.json`), que podrían cambiar en otra versión.

## Instalar

Hace falta systemd, Docker instalado de la forma normal (`/var/lib/docker`) y AppArmor 4 (Ubuntu 24.04 o más nuevo).

**1. Copiar los archivos.** Comprueba primero que llegaron bien:

```bash
cd dicho
sha256sum -c SHA256SUMS
sudo install -d /usr/local/lib/hornet
sudo install -m 755 bin/hornet-* /usr/local/lib/hornet/
sudo install -m 755 bin/hornet /usr/local/lib/hornet/hornet
sudo install -m 644 apparmor/hornet-* /etc/apparmor.d/
sudo install -m 644 systemd/hornet-* /etc/systemd/system/
```

El comando `hornet` se deja aquí con su ruta completa, para no tapar el `hornet` original si ya lo tienes.

**2. Crear el usuario y sus carpetas.** Revisa que el número que le toque no lo use ya un contenedor; si lo usa, elige otro con `--uid`:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin hornet
id hornet
sudo install -d -o hornet -g hornet -m 750 /var/lib/hornet /var/lib/hornet/{servicios,recursos,entradas,archivos}
sudo install -d -o hornet -g hornet -m 750 /var/lib/hornet/entradas/crontabs
```

**3. Escribir lo que ya está autorizado.** Todo lo que no esté en estas listas saldrá como problema. **Lee cada una antes de seguir**: si el servidor ya tiene algo raro, aquí quedaría permitido.

```bash
# Puertos abiertos a todas las direcciones
sudo ss -Hltn | awk '{print $4}' | grep -E '^(0\.0\.0\.0|\*|\[::\]):' | sed 's/.*://' | sort -nu \
  | sudo tee /var/lib/hornet/servicios/permitidos.txt

# Usuarios que pueden abrir una sesión
awk -F: '$7 == "" || $7 ~ /sh$/ {print $1 ":" $7}' /etc/passwd \
  | sudo tee /var/lib/hornet/entradas/usuarios.txt

# Llaves SSH de /root y de cada carpeta de /home
sudo sh -c 'for f in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2; do
  [ -f "$f" ] || continue
  u=$(basename "$(dirname "$(dirname "$f")")")
  sed -e "s/^[[:space:]]*//; s/[[:space:]]*\$//" -e "/^\$/d; /^#/d" "$f" | sed "s|^|$u $(basename "$f") |"
done' | sudo tee /var/lib/hornet/entradas/llaves.txt

# Crontabs de los usuarios
sudo sh -c 'cp /var/spool/cron/crontabs/* /var/lib/hornet/entradas/crontabs/ 2>/dev/null; true'

sudo chown -R hornet:hornet /var/lib/hornet
```

**4. Prender.**

```bash
sudo apparmor_parser -r /etc/apparmor.d/hornet-{servicios,recursos,entradas,archivos}
sudo systemctl daemon-reload
sudo systemctl enable --now hornet-{servicios,recursos,entradas,archivos}.timer
```

Las tres primeras corren cada 5 minutos. La de archivos corre una vez al día, a las 4:30 de Bogotá, porque recorre todo el disco: tardó entre 44 segundos y unos 10 minutos.

## Usarlo

```bash
sudo -u hornet /usr/local/lib/hornet/hornet estado
sudo -u hornet /usr/local/lib/hornet/hornet permitir puerto 8080
sudo -u hornet /usr/local/lib/hornet/hornet ayuda
journalctl -t hornet-servicios -t hornet-recursos -t hornet-entradas -t hornet-archivos --since today
```

Los dos programas de chat hablan MCP por la entrada y la salida, y los prende la aplicación de la IA. Necesitan permiso para leer esos archivos:

```
hornet-chat-sistema /proc / /var/log /var/lib/hornet
hornet-chat-docker /var/lib/docker/containers /sys/fs/cgroup/system.slice
```

## Apagarlo y quitarlo

```bash
sudo systemctl disable --now hornet-{servicios,recursos,entradas,archivos}.timer
sudo rm /etc/systemd/system/hornet-{servicios,recursos,entradas,archivos}.{service,timer}
sudo systemctl daemon-reload
for p in servicios recursos entradas archivos; do sudo apparmor_parser -R /etc/apparmor.d/hornet-$p; sudo rm /etc/apparmor.d/hornet-$p; done
sudo rm -r /usr/local/lib/hornet /var/lib/hornet
sudo userdel hornet
```

## Cómo se probó

Seis programas pasaron entre 3.153 y 9.244 comprobaciones automáticas cada uno. El chat de Docker se probó aparte: su prueba tenía dos errores, y corregidos los pasa completos. Las cuatro revisiones llevan más de 700 corridas en un servidor real, sin fallos. También se comparó su resultado con `ss`, `docker ps` y `ps`, y se comprobó que no pueden escribir fuera de su carpeta.
