# <img src="https://raw.githubusercontent.com/AloreBB/hornet/main/static/hornet-head.png" width="40" alt="Hornet" style="vertical-align: middle" /> Hornet

[🇬🇧 English](README.en.md)

> *Hornet vigila. Hallownest no caerá.*

Monitor de seguridad ligero para servidores Linux. Corre cada 15 minutos, detecta amenazas y envía alertas a Telegram o via push con [ntfy](https://ntfy.sh).

## ¿Qué detecta?

| Check | Qué dispara la alerta |
|-------|----------------------|
| 🔌 Puertos de BD expuestos | PostgreSQL, MySQL, MongoDB, Redis abiertos a `0.0.0.0` |
| 🦠 Procesos sospechosos | Ejecutables corriendo desde `/tmp`, `/dev/shm`, `/var/tmp` |
| 🐳 Infección en contenedores | Binarios sospechosos dentro del `/tmp` de un contenedor |
| 🔥 CPU disparada | Procesos consumiendo >150% CPU por más de 1 minuto |
| 💾 RAM / Disco | Uso por encima de los umbrales configurados |
| 🛡️ fail2ban caído | Detecta si la protección anti fuerza bruta se apaga |
| 🔄 Estado de contenedores | Loops de reinicio y contenedores muertos |
| ⏰ Cambios en crontab | Cron jobs nuevos o modificados (detección de persistencia) |
| 👤 Nuevos usuarios / SSH keys | Detección de backdoors |
| 📡 Conexiones a pools de minería | Tráfico saliente a puertos de minería de criptomonedas |
| 🚪 Puertos nuevos abiertos | Puertos que no estaban en tu línea base |
| 🔐 Binarios SUID sospechosos | Detección de escalada de privilegios |

## Requisitos

- `bash`, `jq`, `docker`
- [`gum`](https://github.com/charmbracelet/gum) — se instala automáticamente con `install.sh`
- Un bot de Telegram (canal principal recomendado) o un servidor [ntfy](https://ntfy.sh) (instancia pública gratuita o self-hosted)

## Instalación

```bash
curl -fsSL https://raw.githubusercontent.com/AloreBB/hornet/main/install.sh | bash
```

> **Nota:** el instalador puede pedir contraseña de `sudo` para instalar `jq` y `gum` en `/usr/local/bin`. Si ya los tienes instalados, no te la pedirá. El resto de la instalación (copiar Hornet, configurar PATH) ocurre en tu directorio home sin permisos elevados.

El instalador:
1. Instala `jq` y `gum` si no están presentes *(requiere sudo)*
2. Copia Hornet a `~/.hornet/`
3. Agrega `hornet` a tu `PATH`
4. Lanza el wizard de configuración interactivo

## Configuración

```bash
hornet init     # crea config.json desde cero
hornet setup    # wizard interactivo (Telegram, ntfy, listas blancas)
```

El repo ya incluye `config.json` con valores de ejemplo. Solo edítalo con tus datos:

```bash
hornet setup    # recomendado: wizard interactivo
# o edita config.json directamente
```

Los tokens se guardan en `~/.config/hornet/credentials` (creado automáticamente por `hornet setup`, fuera del repo):

```bash
TELEGRAM_BOT_TOKEN=...   # token del bot de Telegram
NTFY_TOKEN=...           # token de ntfy (solo si tu servidor lo exige)
AI_API_KEY=...           # key de MiniMax (solo si usas la IA)
```

También puedes exportar `TELEGRAM_BOT_TOKEN`, `NTFY_TOKEN` o `AI_API_KEY` en tu sesión y Hornet los usará directamente.

## Notificaciones

Hornet puede avisar por **Telegram** (canal principal) y/o **ntfy**. Si configuras ambos, cada alerta llega a los dos.

**Telegram:**

1. Crea un bot con [@BotFather](https://t.me/BotFather) (envíale `/newbot`) y copia el token.
2. Envíale cualquier mensaje a tu bot (así Hornet puede encontrar tu chat).
3. Corre `hornet setup` → *Notifications — Telegram*: pega el token, el wizard detecta tu chat ID automáticamente.
4. Verifica con `hornet test` — si lees la prueba, las alertas llegan a su destino.

El chat ID queda en `config.json` → `notifications.telegram_chat_id` y el token en `~/.config/hornet/credentials`.

**ntfy:** `hornet setup` → *Notifications — ntfy*. Por defecto no viene ningún servidor ni topic configurado: si usas la instancia pública de ntfy.sh, elige un topic imposible de adivinar, porque cualquiera que lo conozca puede leer tus alertas.

## IA (opcional)

Hornet puede agregar un análisis corto a cada alerta 🚨/⚠️ con MiniMax (`MiniMax-M3` por defecto).
Configura `config.json` → `ai` (`base_url`, `model`, `explain_alerts: true`) y guarda tu key como `AI_API_KEY` en `~/.config/hornet/credentials`.
Si la IA falla o no está configurada, la alerta se envía igual sin análisis: las alertas nunca dependen de la IA.
Para chatear con memoria por Telegram, mira [docs/hermes.md](docs/hermes.md) (Hermes Agent + servidor MCP de Hornet).

## Alertas de acceso SSH

Cada login SSH genera un aviso inmediato (🔑 si es con key desde IP conocida, ⚠️ si es con contraseña o IP nueva).
Copia la plantilla solo si aún no tienes `~/.ssh/rc` (debe haber uno solo y nunca imprimir nada, o rompería scp/sftp):

```bash
cp ~/.hornet/ssh-rc ~/.ssh/rc
```

Los accesos de otros usuarios se reportan como "Intruso en la puerta" en el siguiente scan (≤15 min).

## Vigilancia externa (healthchecks.io)

Si Hornet deja de escanear en silencio, nadie se enteraría: configura `healthcheck_url` en `config.json` con tu URL de ping de healthchecks.io.
Usa periodo 15 min y gracia 15 min (el scan corre cada 15 min). Cada scan hace ping; si una alerta no se pudo entregar, el ping va a `<url>/fail`.

## Actualizar

```bash
hornet update
```

Compara tu versión local con la última disponible en GitHub y descarga los nuevos archivos si hay una actualización. Tu `config.json` y token nunca se tocan.

## Uso

```bash
# Ejecutar un scan ahora
hornet run

# Ver historial de scans
hornet status

# Enviar una notificación de prueba
hornet test

# Gestionar lista blanca (interactivo)
hornet whitelist

# Gestionar lista blanca (comandos directos)
hornet whitelist list
hornet whitelist add port 25565        # servidor de Minecraft
hornet whitelist add process java      # apps JVM
hornet whitelist add container miapp   # saltar check de /tmp para un contenedor
hornet whitelist add ext dylib         # extensión segura adicional

hornet whitelist remove port 8080

# Desinstalar
hornet uninstall
```

## Estructura de `config.json`

```json
{
  "notifications": {
    "telegram_chat_id": "123456789",
    "url": "https://ntfy.sh",
    "topic": "mis-alertas",
    "icon": ""
  },
  "ai": {
    "base_url": "https://api.minimax.io/anthropic",
    "model": "MiniMax-M3",
    "explain_alerts": false
  },
  "healthcheck_url": "",
  "baseline": {
    "users": ["root:/bin/bash", "miusuario:/bin/bash"],
    "ssh_keys": ["/home/miusuario/.ssh/authorized_keys:SHA256:AbC123..."],
    "crontabs": ["miusuario:HASH_MD5"]
  },
  "whitelist": {
    "ports": [22, 80, 443],
    "processes": [],
    "containers": [],
    "extensions": ["so", "py", "sh"]
  }
}
```

### `baseline` — línea base del sistema

Define el estado **conocido y legítimo** de tu servidor. Si algo cambia respecto a estos valores, Hornet alerta.

| Campo | Qué monitorea |
|-------|--------------|
| `users` | Usuarios con shell de login (`user:shell`). Alerta si aparece uno nuevo. |
| `ssh_keys` | Claves de confianza en `authorized_keys`, una entrada por clave (`archivo:SHA256:huella`). Alerta por cada clave que no esté en la lista, aunque se haya cambiado una por otra. Una key con opciones (`from=`, `command=`…) se confía junto con sus opciones (`archivo:SHA256:huella:opts-hash`): si alguien se las quita, alerta. Una línea que Hornet no logra leer también alerta. El formato viejo `archivo:cantidad` sigue funcionando, pero solo nota si crece el número de líneas. |
| `crontabs` | Hash MD5 del crontab de cada usuario. Alerta si alguien lo modifica. |

Para obtener el hash de tu crontab actual:

```bash
crontab -l | md5sum | cut -d' ' -f1
```

Para generar las entradas de `ssh_keys` con las claves que tienes hoy (revisa antes que todas sean tuyas):

```bash
f=~/.ssh/authorized_keys; ssh-keygen -lf - < "$f" | awk -v f="$f" '{print "\"" f ":" $2 "\","}'
```

Ese comando sirve para keys sin opciones. Para una key con opciones, Hornet alerta en el primer escaneo con la entrada exacta que debes añadir.

### `whitelist` — excepciones conocidas

| Campo | Qué ignora |
|-------|-----------|
| `ports` | Puertos abiertos a internet que son legítimos |
| `processes` | Procesos que pueden consumir mucha CPU sin ser malware |
| `containers` | Contenedores que extraen binarios a `/tmp` legítimamente |
| `extensions` | Extensiones de archivo a ignorar en checks de `/tmp` |

## Scans automáticos (cron)

Agrega a tu crontab (`crontab -e`):

```cron
*/15 * * * * /ruta/a/hornet/monitor.sh >> /ruta/a/hornet/hornet.log 2>&1
```

El instalador configura esto automáticamente.

## Actualizando la línea base

Cuando hagas un cambio legítimo en tu servidor (abrir un nuevo puerto, editar el cron, agregar una SSH key), actualiza la línea base para que Hornet deje de alertar:

```bash
# Recalcular hash del crontab después de editarlo
crontab -l | md5sum | cut -d' ' -f1
# Luego actualiza hornet.json → baseline.crontabs

# O simplemente vuelve a correr el setup
hornet setup
```

## Las alertas se ven así (via Telegram o ntfy)

**🔴 Alerta crítica:**
> ⚔️ PUERTO EXPUESTO — Puerto 5432 (PostgreSQL) abierto a internet en contenedor "mydb". Ciérralo YA.

**🟡 Advertencia:**
> 🟡 MEMORIA — RAM al 87% (20G/23G). Mayores consumidores: node (2.1GB), postgres (1.4GB)...

**✅ Recuperado:**
> ✅ Puerto expuesto cerrado (mydb)

## Licencia

MIT — ver [LICENSE](LICENSE)

---

*El nombre es un homenaje a Hornet de [Hollow Knight](https://www.hollowknight.com/) — la guardiana de Hallownest.*
