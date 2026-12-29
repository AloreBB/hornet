# Contrato: Hornet, archivos sospechosos

Programa que busca en los archivos del sistema programas escondidos en las carpetas temporales de los contenedores, y programas con permiso SUID en lugares raros. Solo mira las tres carpetas temporales de los contenedores prendidos y, para SUID, todo el servidor menos las carpetas de la regla 7. Escribe el aviso en la salida y termina. No ejecuta comandos ni se conecta a nada; otro envía el aviso.

## Uso

    programa CARPETA DOCKER PROC RAIZ

Por ejemplo, `programa /var/lib/hornet/archivos /var/lib/docker/containers /proc /`. Se corre cada cierto tiempo, y cada vez hace una sola revisión. Tiene que correr con permiso para leer todas las carpetas; sin él, avisa que no pudo revisar.

## Reglas

1. **Arranque.** Recibe exactamente cuatro argumentos, y CARPETA es una carpeta que existe. Si no, sale con código 2. Que falte alguna de las otras tres no lo detiene: se trata en la regla 4.
2. **Cómo termina.** Sale con código 0 si escribió un aviso, con 1 si no hay nada nuevo que avisar y con 2 si no pudo trabajar (regla 1) o no pudo escribir el aviso completo en la salida. En la salida solo va el aviso; con los códigos 1 y 2 por la regla 1 no escribe nada. Si no pudo escribir el aviso completo, da igual si queda `estado-nuevo`. Nunca escribe en la salida de errores.
3. **Lo que lee.** Solo abre carpetas y los archivos de la sección «Los archivos», y no cambia nada fuera de CARPETA. De los archivos que encuentra al buscar mira el tipo y los permisos, pero nunca los abre. Un archivo «no sirve» si no se puede leer, si no es un archivo normal, si trae más de 1.048.576 bytes (8.388.608 en el caso de `estado`) o si no cumple su formato. Ninguno de esos casos lo detiene.
4. **No pude revisar.** Hay dos revisiones: contenedores y SUID. Cuando una no se puede hacer, por lo que dicen «Los archivos» o la regla 16, su único problema es `sin-ver`. La otra se hace igual. La excepción es la regla 9.
5. **Programa en una carpeta temporal.** Hay un problema `temporal` por cada archivo normal con al menos un permiso de ejecución (del dueño, del grupo o de los demás) que está dentro de `tmp`, `dev/shm` o `var/tmp` de un contenedor prendido, a cualquier profundidad. Si un contenedor tiene más de 2.000, en lugar de ellos da un solo problema `muchos`, y los `temporal` de ese contenedor que están en `estado` quedan pendientes.
6. **Extensiones permitidas.** No da problema `temporal` un archivo cuyo nombre termina en `.py`, `.sh`, `.so`, en `.so` seguido de una o más partes de `.` y dígitos, como `.so.1.2`, o en `.` y una extensión de `permitidos.txt`. Tampoco los de un contenedor que está en `permitidos.txt`. Las mayúsculas cuentan. Esta regla no vale para `suid`: un programa SUID llamado `x.so` sí da problema.
7. **SUID.** Hay un problema `suid` por cada archivo normal con el permiso SUID que está dentro de RAIZ, a cualquier profundidad, y cuya ruta no está en `permitidos.txt`. No se busca en las carpetas `usr/bin`, `usr/sbin`, `usr/lib`, `snap`, `proc`, `sys`, `opt/google`, `var/lib/docker`, `var/lib/containerd` ni `run/containerd` de RAIZ. Sí se entra en otros discos montados dentro de RAIZ.
8. **Enlaces simbólicos.** No se sigue ninguno que esté dentro de un contenedor o dentro de RAIZ, tampoco si `tmp`, `dev`, `shm` o `var` es un enlace: eso no existe para la búsqueda. Importa por seguridad: un contenedor podría apuntar un enlace a una carpeta del servidor. Solo se siguen `PROC/PID/root` y los propios argumentos, si son enlaces.
9. **Lo que no se puede mirar.** Una carpeta o archivo que desaparece durante la búsqueda se salta, y la búsqueda sigue. Si una carpeta donde hay que buscar existe y no se puede leer, o no se puede mirar un archivo que existe, por permisos o por cualquier otro error, como un disco dañado o una carpeta de red que da error, la búsqueda sigue con las demás y la revisión queda a medias: da los problemas que encontró y además `sin-ver`, y los de `estado` que no encontró quedan pendientes. También se salta lo que tenga una ruta de más de 4.000 bytes. Si `tmp`, `dev`, `shm` o `var` no es una carpeta, no existe para la búsqueda. Si una carpeta de red no contesta ni da error, el programa puede quedarse esperando: quien lo corre lo corta y avisa que Hornet no pudo terminar.
10. **Lo ya avisado.** `estado` tiene los problemas del último aviso que llegó, uno por línea, escritos como dice la tabla «Los problemas». Una línea que no tenga exactamente esa forma se ignora, y una repetida cuenta una vez, en su primer lugar. La última línea vale aunque no termine en `\n`. Si `estado` no sirve por lo que dice la regla 3, se trabaja como si estuviera vacío; eso no es un problema ni se avisa.
11. **Nuevo, sigue y resuelto.** Un problema de ahora que no está en `estado` es nuevo; uno que sí está, sigue. Uno de `estado` que ya no se encuentra está resuelto, salvo que sea de una revisión que ahora no se pudo hacer o quedó a medias, o que la regla 5 lo deje pendiente: ese queda pendiente y no sale en el aviso. Los problemas `sin-ver` nunca quedan pendientes: siguen o se resuelven.
12. **Cuándo avisa.** Hay aviso solo si hay al menos un problema nuevo o uno resuelto. El orden de las líneas de `estado` no cuenta.
13. **`estado-nuevo`.** Al empezar borra `CARPETA/estado-nuevo` si existe. Si hay aviso, antes de escribirlo guarda ahí los problemas nuevos que salieron escritos en el aviso, los que siguen y los pendientes, uno por línea, cada línea terminada en `\n`, en cualquier orden y sin repetir. Los nuevos que quedaron dentro de «… y N más» no se guardan: saldrán como nuevos en la siguiente revisión. Si no queda ninguno, el archivo existe y mide 0 bytes. Lo escribe primero en `CARPETA/.estado-nuevo` y lo renombra, para que nunca se vea a medias. Nunca toca `estado`: quien envía el aviso renombra `estado-nuevo` a `estado` cuando el aviso llegó. Si no hay aviso, al terminar no existe `estado-nuevo`.
14. **Si no puede guardar.** Si falla algún paso de la regla 13, escribe el aviso igual y sale con código 0, sin dejar un `estado-nuevo` incompleto. Es mejor repetir un aviso que perderlo.
15. **El aviso.** Es texto UTF-8 con la forma exacta de «El aviso», y nunca pasa de 4.096 bytes.
16. Termina en menos de 1 segundo con 100 contenedores y 5.000 archivos entre todo, y en menos de 10 segundos con 1.000 contenedores y 100.000 archivos. Si una revisión tiene más de 2.000 problemas, contando cada `muchos` como uno, cuenta como que no se pudo hacer, y la otra se hace igual. Con más de 10.000 líneas en `estado` da igual qué escribe, pero no se cae ni se cuelga. No deja otros archivos en CARPETA.
17. Mide 8.192 bytes o menos.

## Permisos

- Escucha: nada
- Se conecta: nada
- Lee: {2}/, {3}/, {4}/
- Escribe: {1}/
- Procesos: no

## Los archivos

- **Contenedores.** Cada carpeta directa dentro de DOCKER es un contenedor, y sus datos están en su archivo `config.v2.json`. Lo que haya en DOCKER que no sea una carpeta se ignora, y una carpeta sin `config.v2.json` también. Los archivos de un contenedor prendido están en `PROC/PID/root`, donde PID es su `State.Pid`. Si esa ruta no existe, el contenedor se acaba de apagar y se salta. Si existe y no se puede entrar en ella, la revisión queda a medias, como en la regla 9. En el `/proc` de verdad es un enlace especial que lleva a los archivos del contenedor, y al prenderlo se le da permiso para seguirlo. En las pruebas es una carpeta, o un enlace a una carpeta que está dentro de PROC, para que quede dentro de «Permisos». La revisión no se puede hacer si DOCKER o PROC no existe o no se puede leer, si algún `config.v2.json` no sirve o si hay más de 1.000 contenedores.
- **SUID.** La revisión no se puede hacer si RAIZ no existe, no es una carpeta o no se puede leer.
- **`CARPETA/permitidos.txt`.** Si no existe, no permite nada más. Si existe y no sirve, ninguna de las dos revisiones se puede hacer.
- **`CARPETA/estado`.** Lo ya avisado, regla 10.

### Formato de config.v2.json

Es un objeto JSON, en una línea o en varias, con muchos campos que no importan y que pueden traer cualquier cosa, incluidos textos y objetos que tengan adentro estos mismos nombres. Solo cuentan los que están exactamente en este lugar, en cualquier orden:

- `Name`, en el primer nivel: un texto que es `/` y el nombre. El nombre tiene de 1 a 128 caracteres, todos letras sin tilde, números o `_`, `.`, `-`.
- `State`, en el primer nivel: un objeto con `Running`, que es `true` o `false`, y `Pid`, que es un número entero de 0 a 4194304 sin ceros delante. Está prendido si `Running` es `true` y `Pid` es mayor que 0.

No sirve si está vacío, si está cortado antes de cerrar el objeto principal, si falta alguno de estos campos o si uno tiene un valor de otro tipo o forma. Los textos pueden traer escapes como `\"`, `\\` o `\u003c`, y los campos de esta lista nunca los traen. Si un JSON está mal escrito de otra forma o repite un campo, da igual qué decide, pero no se cae ni se cuelga. Puede haber hasta 64 niveles de objetos y listas. Si dos contenedores tienen el mismo nombre, da igual cuál vale.

### Formato de permitidos.txt

Una cosa por línea. Se ignoran las líneas vacías y las que empiezan por `#`. La última línea puede no terminar en `\n`. Cualquier otra línea no cumple el formato.

- `extension EXT`, con EXT de 1 a 16 letras sin tilde o números, sin el punto.
- `contenedor NOMBRE`, con un nombre de contenedor.
- `suid RUTA`, con una RUTA como la de «Los problemas».

## Los problemas

RUTA empieza por `/`. En `temporal` es la ruta dentro del contenedor, como `/tmp/x/minero`; en `suid`, la ruta dentro de RAIZ, como `/home/ana/x`. Se escribe cambiando cada byte que no esté entre `!` y `~`, y también `\`, por `\xHH`, con dos dígitos hexadecimales en minúscula: un espacio es `\x20`. CORTA es RUTA, o sus primeros 100 bytes y `…` si es más larga. REVISIÓN es `contenedores` o `suid`; en el aviso, LA REVISIÓN es `los contenedores` o `los programas SUID`.

| Línea en `estado` | Texto si es nuevo o sigue | Texto si se resolvió |
|---|---|---|
| `sin-ver REVISIÓN` | `No pude revisar bien LA REVISIÓN: faltan datos, no se entienden, no los pude leer o hay más de 2.000 problemas.` | `Ya puedo revisar LA REVISIÓN.` |
| `muchos NOMBRE` | `Hay más de 2.000 programas escondidos en el contenedor NOMBRE. Son tantos que no los nombro.` | `El contenedor NOMBRE ya no tiene más de 2.000 programas escondidos, está permitido o se apagó.` |
| `temporal NOMBRE RUTA` | `Programa escondido en el contenedor NOMBRE: CORTA. Los virus se guardan en carpetas temporales.` | `CORTA ya no se ve en el contenedor NOMBRE: se borró, está permitido o el contenedor se apagó.` |
| `suid RUTA` | `Programa con permiso SUID en un lugar raro: CORTA. Puede dar permisos de root a cualquiera.` | `CORTA ya no está, perdió el permiso SUID o está permitido.` |

## El aviso

La primera línea depende de cuántos problemas hay ahora, sumando los nuevos y los que siguen: `HORNET: hay 1 problema`, `HORNET: hay N problemas` o, si no hay ninguno, `HORNET: todo en orden`.

Después van hasta tres grupos, en este orden: `Nuevo:`, `Sigue:` y `Resuelto:`. Un grupo sin problemas no sale. Cada grupo es una línea vacía, su título y una línea por problema, que es `- ` y el texto de la tabla. Todas las líneas terminan en `\n`, también la última.

- `Nuevo:` muestra hasta 6 problemas, `Sigue:` hasta 3 y `Resuelto:` hasta 3. Si hay más, muestra los primeros y agrega la línea `- … y N más`, donde N es cuántos faltaron.
- En `Nuevo:` y `Sigue:` van por tipo, en el orden de la tabla «Los problemas». Los `sin-ver` van en el orden contenedores, SUID. Los demás, por el texto de su línea en `estado`, comparando byte a byte.
- En `Resuelto:` van en el orden en que están en `estado`.

Ejemplo, con `estado` que traía `suid /opt/viejo`:

```
HORNET: hay 1 problema

Nuevo:
- Programa escondido en el contenedor tienda-web: /tmp/.x/kinsing. Los virus se guardan en carpetas temporales.

Resuelto:
- /opt/viejo ya no está, perdió el permiso SUID o está permitido.
```
