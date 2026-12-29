# Contrato: Hornet, procesos y recursos

Programa que mira en los archivos del sistema si hay procesos sospechosos, procesos que se comen la CPU, poca RAM, poco disco o conexiones raras. Escribe el aviso en la salida y termina. No ejecuta comandos ni se conecta a nada; otro envía el aviso.

## Uso

    programa CARPETA PROC DISCO

Por ejemplo, `programa /var/lib/hornet/recursos /proc /`. Se corre cada cierto tiempo, y cada vez hace una sola revisión. Tiene que correr con permiso para leer los datos de todos los procesos; sin él, avisa que no pudo revisar los procesos ni las conexiones. La excepción es un servidor que esconde los procesos ajenos (`/proc` montado con `hidepid=2`): ahí, sin permiso, no los ve y no puede avisar.

## Reglas

1. **Arranque.** Recibe exactamente tres argumentos, y CARPETA es una carpeta que existe. Si no, sale con código 2. Que falte PROC o DISCO no lo detiene: se trata en la regla 4.
2. **Cómo termina.** Sale con código 0 si escribió un aviso, con 1 si no hay nada nuevo que avisar y con 2 si no pudo trabajar (regla 1) o no pudo escribir el aviso completo en la salida. En la salida solo va el aviso; con los códigos 1 y 2 por la regla 1 no escribe nada. Si no pudo escribir el aviso completo, da igual si queda `estado-nuevo`. Nunca escribe en la salida de errores.
3. **Lo que lee.** Solo lo de la sección «Los archivos», y no lo cambia. Los archivos de PROC son del sistema y dicen medir 0 bytes aunque traigan datos: se leen hasta el final, sin confiar en el tamaño. Un archivo «no sirve» si no se puede leer, si no es un archivo normal, si trae más de 16.777.216 bytes (262.144 en el caso de `estado` y `limites.txt`) o si no cumple su formato. Ninguno de esos casos lo detiene. `PROC/net` puede ser un enlace simbólico, como en Linux, y se sigue. Si `limites.txt`, `estado`, CARPETA o `meminfo` es un enlace, da igual qué decide.
4. **No pude revisar.** Hay cinco revisiones: límites, procesos, RAM, disco y conexiones. Cuando una no se puede hacer, por lo que dice «Los archivos», su único problema es `sin-ver`. Las otras se hacen igual.
5. **Proceso sospechoso.** Hay un problema `sospechoso` por cada proceso cuyo ejecutable está en `/tmp/`, `/dev/shm/`, `/var/tmp/` o `/run/user/`, es decir, su ruta empieza por uno de esos cuatro textos.
6. **CPU.** Hay un problema `cpu` por cada proceso que lleva más de 60 segundos prendido y usa más CPU que el límite `cpu`. Su porcentaje es `(utime + stime) × 100 / (ahora − starttime)`, redondeado hacia abajo, donde `ahora` son los segundos de `uptime` por 100, sin los decimales que sobren. Lleva más de 60 segundos si `ahora − starttime` es mayor que 6.000. Es el promedio desde que arrancó, igual que en `ps`, y pasa de 100 si usa varios núcleos. En un servidor de un solo núcleo no puede pasar de 100: ahí hay que poner un límite `cpu` menor en `limites.txt`.
7. **RAM.** El uso es `(MemTotal − MemAvailable) × 100 / MemTotal`, redondeado hacia abajo. Hay un problema `ram critica` si es mayor que el segundo límite `ram`, y si no, un problema `ram alta` si es mayor que el primero.
8. **Disco.** Se pide al sistema el espacio del disco donde está DISCO, con `statfs`. Con usados = bloques totales − bloques libres, el uso es `usados × 100 / (usados + bloques disponibles para usuarios sin privilegios)`, redondeado hacia arriba, igual que en `df`. Si esa suma es 0, el uso es 0. Hay un problema `disco critico` si es mayor que el segundo límite `disco`, y si no, un problema `disco alto` si es mayor que el primero.
9. **Minería.** Hay un problema `mineria` por cada dirección y puerto del otro lado, sin repetir, de las conexiones establecidas cuyo puerto del otro lado es 3333, 4444, 5555, 8888, 9999, 13333, 14333, 14433, 14444 o 45560 y cuya dirección es pública. También cuentan las que entran al servidor, así que puede haber una falsa alarma; por eso el aviso solo dice lo que se vio. Las conexiones de los contenedores que tienen red propia no salen en esos archivos y no se revisan.
10. **Muchas conexiones.** Hay un problema `conexiones` por cada proceso que tiene abiertas más conexiones establecidas que el límite `conexiones`. Una conexión que el proceso tiene abierta varias veces cuenta una vez.
11. **Ignorados.** Un proceso cuyo NOMBRE está en una línea `ignora` de `limites.txt` no da problemas `sospechoso`, `cpu` ni `conexiones`. La comparación es exacta.
12. **Lo ya avisado.** `estado` tiene los problemas del último aviso que llegó, uno por línea, escritos como dice la tabla «Los problemas». Una línea que no tenga exactamente esa forma se ignora, y una repetida cuenta una vez, en su primer lugar. La última línea vale aunque no termine en `\n`. Si `estado` no sirve por lo que dice la regla 3, se trabaja como si estuviera vacío; eso no es un problema ni se avisa.
13. **Nuevo, sigue y resuelto.** Un problema de ahora que no está en `estado` es nuevo; uno que sí está, sigue. Uno de `estado` que ya no se encuentra está resuelto, con tres excepciones. Si es de una revisión que ahora no se pudo hacer, queda pendiente y no sale en el aviso; los `sin-ver` nunca quedan pendientes. Y si `ram alta` pasó a `ram critica`, o `disco alto` a `disco critico`, el anterior se olvida: no sale en el aviso ni queda pendiente. También se olvida un `sospechoso`, `cpu` o `conexiones` cuyo NOMBRE está ahora entre los ignorados.
14. **Cuándo avisa.** Hay aviso solo si hay al menos un problema nuevo o uno resuelto. El orden de las líneas de `estado` no cuenta.
15. **`estado-nuevo`.** Al empezar borra `CARPETA/estado-nuevo` si existe. Si hay aviso, antes de escribirlo guarda ahí los problemas nuevos que salieron escritos en el aviso, los que siguen y los pendientes, uno por línea, cada línea terminada en `\n`, en cualquier orden y sin repetir. Los nuevos que quedaron dentro de «… y N más» no se guardan: saldrán como nuevos en la siguiente revisión. Si no queda ninguno, el archivo existe y mide 0 bytes. Lo escribe primero en `CARPETA/.estado-nuevo` y lo renombra, para que nunca se vea a medias. Nunca toca `estado`: quien envía el aviso renombra `estado-nuevo` a `estado` cuando el aviso llegó. Si no hay aviso, al terminar no existe `estado-nuevo`.
16. **Si no puede guardar.** Si falla algún paso de la regla 15, escribe el aviso igual y sale con código 0, sin dejar un `estado-nuevo` incompleto. Es mejor repetir un aviso que perderlo.
17. **El aviso.** Es texto UTF-8 con la forma exacta de «El aviso», y nunca pasa de 4.096 bytes.
18. Termina en menos de 1 segundo con 500 procesos, 2.000 conexiones y 10.000 archivos abiertos entre todos, y en menos de 5 segundos con 3.000 procesos, 10.000 conexiones y 50.000 archivos abiertos. Con más que eso no se cae ni se cuelga. No deja otros archivos en CARPETA.
19. Mide 8.192 bytes o menos.

## Permisos

- Escucha: nada
- Se conecta: nada
- Lee: {2}/, {3}
- Escribe: {1}/
- Procesos: no

## Los archivos

- **Límites.** `CARPETA/limites.txt`. Si no existe, se usan los límites de siempre y no es un problema. Si existe y no sirve, la revisión no se puede hacer, y las demás usan los límites de siempre, sin ignorar a nadie.
- **Procesos.** Cada carpeta directa de PROC cuyo nombre es un número de 1 a 4194304 sin ceros delante es un proceso, y ese número es su PID. De cada uno importan `stat`, el enlace `exe` y la carpeta `fd`. Un proceso puede desaparecer a mitad de la lectura: si su `stat` no sirve por otra causa que un permiso negado, ese proceso no existe. Si el enlace `exe` no existe, no es sospechoso, como los procesos del sistema; si `fd` no existe, no tiene conexiones. La revisión no se puede hacer si a algún proceso el sistema le niega por permisos leer `stat` o `exe`, si PROC no existe o no se puede leer, o si `PROC/uptime` no existe o no sirve. Es dueña de los problemas `sospechoso` y `cpu`.
- **RAM.** `PROC/meminfo`. La revisión no se puede hacer si no existe o no sirve.
- **Disco.** La revisión no se puede hacer si DISCO no existe o `statfs` falla.
- **Conexiones.** `PROC/net/tcp` y `PROC/net/tcp6`. Si `tcp6` no existe, el servidor no tiene IPv6 y no pasa nada. La revisión no se puede hacer si falta `tcp`, si uno de los dos existe y no sirve, o si a algún proceso el sistema le niega por permisos leer `stat`, listar `fd` o leer uno de sus enlaces. Es dueña de los problemas `mineria` y `conexiones`. Si PROC no se puede leer, tampoco se puede hacer.
- **`CARPETA/estado`.** Lo ya avisado, regla 12.

### Formato de limites.txt

Una línea por límite. Las palabras se separan con un solo espacio. Se ignoran las líneas vacías y las que empiezan por `#`. La última línea puede no terminar en `\n`. Los números van sin ceros delante.

- `cpu N`, con N de 1 a 100000. Si falta, 150.
- `ram N M`, con N y M de 0 a 100 y N menor o igual que M. Si falta, 80 y 90.
- `disco N M`, igual que `ram`. Si falta, 85 y 90.
- `conexiones N`, con N de 0 a 1000000. Si falta, 50.
- `ignora NOMBRE`, con un NOMBRE como lo define «Los problemas». Puede haber hasta 200.

Cualquier otra línea, o repetir `cpu`, `ram`, `disco` o `conexiones`, no cumple el formato.

### Formato de los archivos de PROC

- **`uptime`.** Empieza por los segundos que lleva prendido el servidor, con dos decimales, como `35031.77`; después hay un espacio. Lo demás da igual.
- **`meminfo`.** Una línea por dato. Importan `MemTotal:` y `MemAvailable:`, que están al principio de su línea y después traen uno o más espacios, un número y ` kB`. Los dos tienen que estar, `MemTotal` tiene que ser mayor que 0, y si `MemAvailable` es mayor que `MemTotal` el uso es 0. Las demás líneas dan igual.
- **`PID/stat`.** Una línea como `812 (nombre) S 1 812 …`. El nombre va entre el primer `(` y el último `)` y puede traer cualquier byte, incluidos espacios y paréntesis. Después del último `)` hay un espacio y siguen los campos separados por un espacio; el primero de ellos es el campo 3. Importan los números `utime`, que es el campo 14, `stime`, el 15, y `starttime`, el 22, los tres en centésimas de segundo. Si falta alguno, no sirve.
- **`PID/exe`.** Es un enlace simbólico. Su texto es la ruta del ejecutable, que se usa tal cual, también si termina en ` (deleted)`. No se abre lo que hay al otro lado.
- **`PID/fd/`.** Tiene enlaces simbólicos. Uno con el texto `socket:[N]` es una conexión abierta por ese proceso, y N es su número. Los demás dan igual.
- **`net/tcp` y `net/tcp6`.** El archivo termina en `\n`; vacío o sin ese final, no cumple el formato. La primera línea es un título: su primera palabra es `sl`. En cada línea siguiente los campos van separados por uno o más espacios, y puede haber espacios al principio y al final. Tiene que haber al menos diez. El tercero es la dirección y el puerto del otro lado, en hexadecimal y separados por `:`; la dirección tiene 8 dígitos en `tcp` y 32 en `tcp6`, y el puerto 4. El cuarto es el estado, de 2 dígitos hexadecimales, y `01` es establecida. El décimo es el número de la conexión, en decimal. Las letras pueden ser mayúsculas o minúsculas. Los demás campos dan igual.

En `tcp` la dirección trae los cuatro bytes al revés: `0100007F` es `127.0.0.1`. En `tcp6` son cuatro grupos de 8 dígitos, y cada grupo trae sus cuatro bytes al revés: `0000000000000000FFFF00000100007F` es `::ffff:127.0.0.1`. Una dirección que empieza por `::ffff:` (diez bytes en 0 y dos en FF) se trata en todo como la IPv4 de sus últimos cuatro bytes. El puerto no va al revés.

Una dirección IPv4 es pública si no está en `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12` ni `192.168.0.0/16`. Una IPv6 es pública si no es `::`, `::1` ni está en `fc00::/7` o `fe80::/10`.

## Los problemas

En esta tabla, PID es el número del proceso. NOMBRE sale del nombre de `stat`: sus primeros 15 bytes, y cada byte que no sea letra sin tilde, número, `.`, `_` o `-` se cambia por `?`; si el nombre está vacío, es `?`. RUTA es el texto de `exe`: sus primeros 80 bytes, y cada byte que no esté entre el espacio y `~` se cambia por `?`. DESTINO es la dirección, `:` y el puerto en decimal: la IPv4 como `93.184.216.34:3333`, y la IPv6 con sus ocho grupos de cuatro dígitos hexadecimales en minúscula, sin acortar y entre corchetes, como `[2001:0db8:0000:0000:0000:0000:0000:0001]:3333`. N es el porcentaje o la cantidad.

REVISIÓN es `limites`, `procesos`, `ram`, `disco` o `conexiones`; en el aviso, LA REVISIÓN es `los límites`, `los procesos`, `la RAM`, `el disco` o `las conexiones`.

| Línea en `estado` | Texto si es nuevo o sigue | Texto si se resolvió |
|---|---|---|
| `sin-ver REVISIÓN` | `No pude revisar LA REVISIÓN: faltan sus datos, no se entienden o no tengo permiso para leerlos.` | `Ya puedo revisar LA REVISIÓN.` |
| `sospechoso PID NOMBRE` | `Proceso sospechoso: NOMBRE (PID PID) corre desde una carpeta temporal: RUTA. Casi siempre es un virus.` | `El proceso sospechoso NOMBRE (PID PID) ya no está.` |
| `mineria DESTINO` | `Posible minería: hay una conexión abierta con DESTINO, un puerto típico de minar criptomonedas.` | `Ya no hay conexión con DESTINO.` |
| `ram critica` | `RAM crítica: N% en uso. Los que más usan: LISTA.` | `La RAM salió del nivel crítico.` |
| `disco critico` | `Disco crítico: N% en uso.` | `El disco salió del nivel crítico.` |
| `cpu PID NOMBRE` | `CPU: NOMBRE (PID PID) usa N%. Si no lo conoces, puede ser un minero.` | `NOMBRE (PID PID) ya no se come la CPU.` |
| `ram alta` | `RAM alta: N% en uso. Los que más usan: LISTA.` | `La RAM volvió a lo normal.` |
| `disco alto` | `Disco alto: N% en uso.` | `El disco volvió a lo normal.` |
| `conexiones PID NOMBRE` | `NOMBRE (PID PID) tiene N conexiones abiertas a la vez.` | `NOMBRE (PID PID) ya no tiene tantas conexiones.` |

LISTA son hasta tres procesos, del que más RAM usa al que menos, separados por `, `. Cada uno es `NOMBRE (N MB)`, donde N es el campo 24 de `stat` (páginas de 4.096 bytes) pasado a MB de 1.048.576 bytes, redondeado hacia abajo. Si dos usan las mismas páginas, va primero el de menor PID. Los ignorados también cuentan aquí. Si a un proceso le falta el campo 24 o es negativo, vale 0. Si no hay ningún proceso o no se pudo hacer la revisión de procesos, LISTA es `no se sabe`.

En `estado`, el PID es un número de 1 a 4194304 sin ceros delante, NOMBRE tiene de 1 a 15 caracteres de los permitidos o `?`, y DESTINO tiene la forma de arriba, con uno de los puertos de la regla 9.

## El aviso

La primera línea depende de cuántos problemas hay ahora, sumando los nuevos y los que siguen: `HORNET: hay 1 problema`, `HORNET: hay N problemas` o, si no hay ninguno, `HORNET: todo en orden`.

Después van hasta tres grupos, en este orden: `Nuevo:`, `Sigue:` y `Resuelto:`. Un grupo sin problemas no sale. Cada grupo es una línea vacía, su título y una línea por problema, que es `- ` y el texto de la tabla. Todas las líneas terminan en `\n`, también la última.

- `Nuevo:` muestra hasta 8 problemas, `Sigue:` hasta 4 y `Resuelto:` hasta 4. Si hay más, muestra los primeros y agrega la línea `- … y N más`, donde N es cuántos faltaron.
- En `Nuevo:` y `Sigue:` van por tipo, en el orden de la tabla «Los problemas». Los `sin-ver` van en el orden límites, procesos, RAM, disco, conexiones. Los `sospechoso`, `cpu` y `conexiones`, por PID de menor a mayor. Los `mineria`, en el orden en que aparecen sus conexiones, primero las de `tcp` y después las de `tcp6`.
- En `Resuelto:` van en el orden en que están en `estado`.

Ejemplo, con `estado` que traía `ram critica` y `cpu 812 xmrig`:

```
HORNET: hay 2 problemas

Nuevo:
- Proceso sospechoso: kdevtmpfsi (PID 4120) corre desde una carpeta temporal: /tmp/kdevtmpfsi (deleted). Casi siempre es un virus.
- RAM alta: 84% en uso. Los que más usan: postgres (2210 MB), node (912 MB), kdevtmpfsi (640 MB).

Resuelto:
- La RAM salió del nivel crítico.
- xmrig (PID 812) ya no se come la CPU.
```
