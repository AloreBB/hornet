# Contrato: Hornet, servicios y puertos

Programa que mira en los archivos del sistema si hay bases de datos expuestas, contenedores que se reinician o están muertos, fail2ban apagado o puertos nuevos. Escribe el aviso en la salida y termina. No ejecuta comandos ni se conecta a nada; otro envía el aviso.

## Uso

    programa CARPETA DOCKER PROC UNIDADES

Por ejemplo, `programa /var/lib/hornet/servicios /var/lib/docker/containers /proc /sys/fs/cgroup/system.slice`. Se corre cada cierto tiempo, y cada vez hace una sola revisión.

## Reglas

1. **Arranque.** Recibe exactamente cuatro argumentos, y CARPETA es una carpeta que existe. Si no, sale con código 2. Que falte alguna de las otras tres no lo detiene: se trata en la regla 4.
2. **Cómo termina.** Sale con código 0 si escribió un aviso, con 1 si no hay nada nuevo que avisar y con 2 si no pudo trabajar (regla 1) o no pudo escribir el aviso completo en la salida. En la salida solo va el aviso; con los códigos 1 y 2 por la regla 1 no escribe nada. Si no pudo escribir el aviso completo, da igual si queda `estado-nuevo`. Nunca escribe en la salida de errores.
3. **Lo que lee.** Solo los archivos de la sección «Los archivos», y no los cambia. Los de PROC y UNIDADES son del sistema y dicen medir 0 bytes aunque traigan datos: se leen hasta el final, sin confiar en el tamaño. Un archivo «no sirve» si no se puede leer, si no es un archivo normal, si trae más de 16.777.216 bytes (262.144 en el caso de `estado`, 1.048.576 en el de `permitidos.txt` y 1.048.576 en el de cada `config.v2.json`) o si no cumple su formato. Ninguno de esos casos lo detiene. `PROC/net` puede ser un enlace simbólico, como en Linux, y se sigue. Si otro de los archivos o carpetas es un enlace, da igual qué decide.
4. **No pude revisar.** Hay tres revisiones: contenedores, fail2ban y puertos. Cuando una no se puede hacer, por lo que dice «Los archivos», su único problema es `sin-ver`. Las otras se hacen igual.
5. **Base de datos expuesta.** Hay un problema `bd` por cada contenedor prendido y cada servicio de la tabla «Bases de datos» que tenga al menos una publicación abierta en ese puerto de adentro, con protocolo `tcp`. Está abierta si su `HostIp` es `0.0.0.0`, `::` o vacío. El puerto de afuera da igual. Si hay varias abiertas para el mismo servicio, hay un solo problema y en el aviso va la primera de su lista.
6. **Contenedores.** Hay un problema `reinicia` por cada contenedor con `Restarting` verdadero y un problema `muerto` por cada uno con `Dead` verdadero. Uno puede tener los dos. Un contenedor apagado no es problema.
7. **fail2ban.** Está prendido si `UNIDADES/fail2ban.service/cgroup.procs` trae al menos un dígito. Si ese archivo o su carpeta no existe, o no trae ningún dígito, hay un problema `fail2ban`.
8. **Puerto nuevo.** Hay un problema `puerto` por cada puerto que escucha en todas las direcciones, en `tcp` o en `tcp6`, y no está en `permitidos.txt`. Si sale en `tcp` y en `tcp6` es un solo problema. El puerto 0 no cuenta. Un puerto puede dar a la vez un problema `bd` y uno `puerto`.
9. **Lo ya avisado.** `estado` tiene los problemas del último aviso que llegó, uno por línea, escritos como dice la tabla «Los problemas». Una línea que no tenga exactamente esa forma se ignora, y una repetida cuenta una vez, en su primer lugar. La última línea vale aunque no termine en `\n`. Si `estado` no sirve por lo que dice la regla 3, se trabaja como si estuviera vacío; eso no es un problema ni se avisa.
10. **Nuevo, sigue y resuelto.** Un problema de ahora que no está en `estado` es nuevo; uno que sí está, sigue. Uno de `estado` que ya no se encuentra está resuelto, salvo que sea de una revisión que ahora no se pudo hacer: ese queda pendiente y no sale en el aviso. Los problemas `sin-ver` nunca quedan pendientes: siguen o se resuelven.
11. **Cuándo avisa.** Hay aviso solo si hay al menos un problema nuevo o uno resuelto. El orden de las líneas de `estado` no cuenta.
12. **`estado-nuevo`.** Al empezar borra `CARPETA/estado-nuevo` si existe. Si hay aviso, antes de escribirlo guarda ahí los problemas nuevos que salieron escritos en el aviso, los que siguen y los pendientes, uno por línea, cada línea terminada en `\n`, en cualquier orden y sin repetir. Los nuevos que quedaron dentro de «… y N más» no se guardan: saldrán como nuevos en la siguiente revisión. Si no queda ninguno, el archivo existe y mide 0 bytes. Lo escribe primero en `CARPETA/.estado-nuevo` y lo renombra, para que nunca se vea a medias. Nunca toca `estado`: quien envía el aviso renombra `estado-nuevo` a `estado` cuando el aviso llegó. Si no hay aviso, al terminar no existe `estado-nuevo`.
13. **Si no puede guardar.** Si falla algún paso de la regla 12, escribe el aviso igual y sale con código 0, sin dejar un `estado-nuevo` incompleto. Es mejor repetir un aviso que perderlo.
14. **El aviso.** Es texto UTF-8 con la forma exacta de «El aviso», y nunca pasa de 4.096 bytes.
15. Termina en menos de 1 segundo con 200 contenedores y 5.000 líneas en `tcp`, y en menos de 5 segundos con 1.000 contenedores y 60.000 líneas. No deja otros archivos en CARPETA.
16. Mide 8.192 bytes o menos.

## Permisos

- Escucha: nada
- Se conecta: nada
- Lee: {2}/, {3}/net/tcp, {3}/net/tcp6, {4}, {4}/fail2ban.service/cgroup.procs, {4}/docker.service/cgroup.procs
- Escribe: {1}/
- Procesos: no

## Los archivos

- **Contenedores.** Cada carpeta directa dentro de DOCKER es un contenedor, y sus datos están en su archivo `config.v2.json`. Lo que haya en DOCKER que no sea una carpeta se ignora, y una carpeta sin `config.v2.json` también: Docker la está creando o borrando. Si DOCKER está vacía no hay contenedores. La revisión no se puede hacer si DOCKER no existe o no se puede leer, si algún `config.v2.json` no sirve, si hay más de 1.000 contenedores o si Docker está apagado: `UNIDADES/docker.service/cgroup.procs` no existe, no se puede leer o no trae ningún dígito.
- **fail2ban.** El archivo de la regla 7. La revisión no se puede hacer si UNIDADES no existe o no es una carpeta, o si el archivo existe y no se puede leer.
- **Puertos.** `PROC/net/tcp`, `PROC/net/tcp6` y `CARPETA/permitidos.txt`. Si `tcp6` no existe, el servidor no tiene IPv6 y no pasa nada. La revisión no se puede hacer si falta `tcp` o `permitidos.txt`, o si uno de los tres existe y no sirve.
- **`CARPETA/estado`.** Lo ya avisado, regla 9.

### Formato de config.v2.json

Es un objeto JSON, en una línea o en varias, con muchos campos que no importan y que pueden traer cualquier cosa, incluidos textos y objetos que tengan adentro estos mismos nombres. Solo cuentan los que están exactamente en este lugar, en cualquier orden:

- `Name`, en el primer nivel: un texto que es `/` y el nombre. El nombre tiene de 1 a 128 caracteres, todos letras sin tilde, números o `_`, `.`, `-`.
- `State`, en el primer nivel: un objeto con `Running`, `Restarting` y `Dead`, que son `true` o `false`. Está prendido si `Running` es `true`.
- `NetworkSettings`, en el primer nivel: un objeto. Su campo `Ports` puede faltar, ser `null` o ser un objeto. En ese objeto cada campo se llama `PUERTO/PROTOCOLO`, como `5432/tcp`, y vale `null` (sin publicar) o una lista de publicaciones, que puede estar vacía. Cada publicación es un objeto con los textos `HostIp` y `HostPort`. `HostPort` es un puerto de 1 a 65535 sin ceros delante.

No sirve si está vacío, si está cortado antes de cerrar el objeto principal, si falta `Name`, `State`, uno de sus tres campos o `NetworkSettings`, o si uno de los campos de esta lista tiene un valor de otro tipo o forma. En `Ports` solo importa la forma de los campos que se llaman `5432/tcp`, `3306/tcp`, `27017/tcp` y `6379/tcp`; los demás dan igual. Los textos pueden traer escapes como `\"`, `\\` o `\u003c`, y los campos de esta lista nunca los traen. Si un JSON está mal escrito de otra forma o repite un campo, da igual qué decide, pero no se cae ni se cuelga. Puede haber hasta 64 niveles de objetos y listas. Si dos contenedores tienen el mismo nombre, da igual cuál vale.

### Formato de tcp y tcp6

- El archivo termina en `\n`; vacío o sin ese final, no cumple el formato. La primera línea es un título: su primera palabra es `sl`. Lo demás de esa línea da igual.
- En cada línea siguiente, los campos van separados por uno o más espacios, y puede haber espacios al principio y al final. Importan el segundo y el cuarto; tiene que haber al menos cuatro, y el contenido de los demás da igual. Una línea vacía no cumple el formato.
- El segundo es la dirección propia y el puerto, en hexadecimal y separados por `:`. La dirección tiene 8 dígitos en `tcp` y 32 en `tcp6`; el puerto tiene 4. El cuarto es el estado, de 2 dígitos. Las letras pueden ser mayúsculas o minúsculas.
- Escucha en todas las direcciones la línea que tiene la dirección toda en ceros y el estado `0A`. Ejemplo: `00000000:1F90` con estado `0A` es el puerto 8080.

### Formato de permitidos.txt

Un puerto por línea, de 1 a 65535 y sin ceros delante. Se ignoran los espacios, las tabulaciones y los `\r` al principio y al final de cada línea, las líneas vacías y las que empiezan por `#`. Cualquier otra línea no cumple el formato. La última línea puede no terminar en `\n`. Un archivo vacío es correcto: no permite ningún puerto.

## Bases de datos

| Puerto de adentro | SERVICIO |
|---|---|
| 5432 | `PostgreSQL` |
| 3306 | `MySQL` |
| 27017 | `MongoDB` |
| 6379 | `Redis` |

## Los problemas

En esta tabla, NOMBRE es el nombre del contenedor, SERVICIO sale de «Bases de datos», PUERTO va en decimal, y PUBLICACIÓN es `HostIp:HostPort->PUERTO/tcp`, con `0.0.0.0` si `HostIp` está vacío y con PUERTO de adentro: por ejemplo `0.0.0.0:15432->5432/tcp` o `:::5432->5432/tcp`. REVISIÓN es `contenedores`, `fail2ban` o `puertos`; en el aviso, LA REVISIÓN es `los contenedores`, `fail2ban` o `los puertos`.

| Línea en `estado` | Texto si es nuevo o sigue | Texto si se resolvió |
|---|---|---|
| `sin-ver REVISIÓN` | `No pude revisar LA REVISIÓN: faltan sus datos o no se entienden.` | `Ya puedo revisar LA REVISIÓN.` |
| `bd SERVICIO NOMBRE` | `Base de datos expuesta: SERVICIO de NOMBRE está abierto a todas las redes (PUBLICACIÓN). Ciérralo ya.` | `SERVICIO de NOMBRE ya no está expuesto.` |
| `fail2ban` | `fail2ban está apagado: SSH quedó sin protección contra intentos repetidos. Préndelo con: sudo systemctl restart fail2ban` | `fail2ban volvió a funcionar.` |
| `puerto PUERTO` | `Puerto nuevo: PUERTO está abierto a todas las redes y no está permitido. Para ver quién lo abrió: sudo ss -tlnp` | `El puerto PUERTO ya está cerrado o permitido.` |
| `reinicia NOMBRE` | `NOMBRE se estaba reiniciando al revisar. Algo lo puede estar tumbando.` | `NOMBRE no se estaba reiniciando en esta revisión.` |
| `muerto NOMBRE` | `NOMBRE está muerto.` | `NOMBRE ya no está muerto.` |

## El aviso

La primera línea depende de cuántos problemas hay ahora, sumando los nuevos y los que siguen: `HORNET: hay 1 problema`, `HORNET: hay N problemas` o, si no hay ninguno, `HORNET: todo en orden`.

Después van hasta tres grupos, en este orden: `Nuevo:`, `Sigue:` y `Resuelto:`. Un grupo sin problemas no sale. Cada grupo es una línea vacía, su título y una línea por problema, que es `- ` y el texto de la tabla. Todas las líneas terminan en `\n`, también la última.

- `Nuevo:` muestra hasta 8 problemas, `Sigue:` hasta 4 y `Resuelto:` hasta 4. Si hay más, muestra los primeros y agrega la línea `- … y N más`, donde N es cuántos faltaron.
- En `Nuevo:` y `Sigue:` van por tipo, en el orden de la tabla «Los problemas». Los `sin-ver` van en el orden contenedores, fail2ban, puertos. Los `bd` van por nombre de contenedor, comparando byte a byte, y dentro de cada uno en el orden de «Bases de datos». Los `puerto`, de menor a mayor. Los `reinicia` y `muerto`, por nombre de contenedor.
- En `Resuelto:` van en el orden en que están en `estado`.

Ejemplo, con `estado` que traía `fail2ban` y `puerto 9000`:

```
HORNET: hay 2 problemas

Nuevo:
- Base de datos expuesta: PostgreSQL de tienda-db está abierto a todas las redes (0.0.0.0:5432->5432/tcp). Ciérralo ya.

Sigue:
- fail2ban está apagado: SSH quedó sin protección contra intentos repetidos. Préndelo con: sudo systemctl restart fail2ban

Resuelto:
- El puerto 9000 ya está cerrado o permitido.
```
