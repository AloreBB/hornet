# Contrato: Hornet, quién puede entrar

Programa que mira en los archivos del sistema si hay usuarios, llaves SSH o tareas de cron que nadie autorizó, y quién entró por SSH. Solo mira los crontabs de usuario y las llaves de CASAS y CASA-ROOT: no mira `/etc/crontab`, `/etc/cron.d` ni las llaves guardadas en otros lugares. Escribe el aviso en la salida y termina. No ejecuta comandos ni se conecta a nada; otro envía el aviso.

## Uso

    programa CARPETA PASSWD CASAS CASA-ROOT CRON REGISTRO

Por ejemplo, `programa /var/lib/hornet/entradas /etc/passwd /home /root /var/spool/cron/crontabs /var/log/auth.log`. Se corre cada cierto tiempo, y cada vez hace una sola revisión. Tiene que correr con permiso para leer todos esos archivos; sin él, avisa que no pudo.

## Reglas

1. **Arranque.** Recibe exactamente seis argumentos, y CARPETA es una carpeta que existe. Si no, sale con código 2. Que falte algo de los demás no lo detiene: se trata en la regla 4.
2. **Cómo termina.** Sale con código 0 si escribió un aviso, con 1 si no hay nada nuevo que avisar y con 2 si no pudo trabajar (regla 1) o no pudo escribir el aviso completo en la salida. En la salida solo va el aviso; con los códigos 1 y 2 por la regla 1 no escribe nada. Si no pudo escribir el aviso completo, da igual si queda `estado-nuevo`. Nunca escribe en la salida de errores.
3. **Lo que lee.** Solo los archivos de la sección «Los archivos», y no cambia ninguno fuera de CARPETA. Un archivo «no sirve» si no se puede leer, si no es un archivo normal, si trae más de 1.048.576 bytes (8.388.608 en el caso de `estado` y `llaves.txt`, y sin límite en el de REGISTRO, que se lee por partes) o si no cumple su formato. Ninguno de esos casos lo detiene. Los enlaces simbólicos se siguen solo si llevan a algo que está en «Permisos»; si no, el archivo cuenta como que existe y no sirve. Un enlace roto que apunta dentro de «Permisos» cuenta como que el archivo no existe; si está roto y apunta afuera, da igual cuál de las dos cosas decide.
4. **No pude revisar.** Hay cuatro revisiones: usuarios, llaves, crontabs y accesos. Cuando una no se puede hacer, por lo que dice «Los archivos», su único problema es `sin-ver`. Las otras se hacen igual.
5. **Usuario nuevo.** Hay un problema `usuario` por cada línea de PASSWD con la que se puede abrir una sesión y que no está en `usuarios.txt`. Se puede abrir si su último campo está vacío o termina en `sh`.
6. **Llave no autorizada.** Hay un problema `llave` por cada llave de un archivo de llaves que no está en `llaves.txt` con el mismo usuario, el mismo archivo y el mismo texto. Si la misma llave está repetida en un archivo, es un solo problema.
7. **Llaves que no se pueden leer.** Si un archivo de llaves existe y no sirve, hay un problema `ilegible` y sus llaves no se revisan. Los demás archivos de llaves se revisan igual.
8. **Crontab cambiado.** `CARPETA/crontabs/USUARIO` es la copia autorizada del crontab `CRON/USUARIO`. Hay un problema `crontab` si los dos existen y no son iguales byte a byte, si existe la copia y no el crontab, o si existe el crontab, no hay copia y el crontab tiene al menos una línea que no está vacía ni empieza por `#`. Los espacios y tabulaciones al principio de la línea no cuentan. Si uno de los dos existe y no sirve, también hay problema.
9. **Accesos.** Muestra las entradas por SSH que aparecieron en REGISTRO después de la última lectura, salvo las de los usuarios de `ignorados.txt`. Un acceso se muestra una sola vez; no es un problema, no se guarda como tal y no se resuelve.
10. **Hasta dónde leyó.** `estado` puede tener una línea `leido NODO BYTES`: el número de nodo (inode) del archivo que leyó la última vez y hasta qué byte llegó. Si REGISTRO tiene ese nodo y mide BYTES o más, sigue desde ahí. Si tiene ese nodo y mide menos, lo lee desde el principio. Si no lo tiene, pero `REGISTRO.1` sí y mide BYTES o más, es que el sistema lo cambió por uno nuevo: lee lo que faltaba de `REGISTRO.1` y después todo REGISTRO. En cualquier otro caso con línea `leido`, lee REGISTRO desde el principio. Si no hay línea `leido`, es la primera vez: no muestra ningún acceso y se ubica al final. Solo cuentan las líneas terminadas en `\n`; si la última está a medias, BYTES queda antes de ella.
11. **Lo ya avisado.** Además de `leido`, `estado` tiene los problemas del último aviso que llegó, uno por línea, escritos como dice la tabla «Los problemas». Una línea que no tenga exactamente esa forma se ignora, y una repetida cuenta una vez, en su primer lugar; de `leido` vale la primera. La última línea vale aunque no termine en `\n`. Si `estado` no sirve por lo que dice la regla 3, se trabaja como si estuviera vacío; eso no es un problema ni se avisa.
12. **Nuevo, sigue y resuelto.** Un problema de ahora que no está en `estado` es nuevo; uno que sí está, sigue. Uno de `estado` que ya no se encuentra está resuelto, salvo que sea de una revisión que ahora no se pudo hacer, o una `llave` de un archivo que ahora da `ilegible`: ese queda pendiente y no sale en el aviso. Los problemas `sin-ver` nunca quedan pendientes: siguen o se resuelven.
13. **Cuándo avisa.** Hay aviso solo si hay al menos un problema nuevo, uno resuelto o un acceso que mostrar. El orden de las líneas de `estado` no cuenta.
14. **`estado-nuevo`.** Al empezar borra `CARPETA/estado-nuevo` si existe. Si hay aviso, antes de escribirlo guarda ahí la línea `leido` al día, los problemas nuevos que salieron escritos en el aviso, los que siguen y los pendientes, uno por línea, cada línea terminada en `\n`, en cualquier orden y sin repetir. Los nuevos que quedaron dentro de «… y N más» no se guardan: saldrán como nuevos en la siguiente revisión. Si la revisión de accesos no se pudo hacer, la línea `leido` queda como estaba, o no va si no había. Lo escribe primero en `CARPETA/.estado-nuevo` y lo renombra, para que nunca se vea a medias. Quien envía el aviso renombra `estado-nuevo` a `estado` cuando el aviso llegó.
15. **Si no hay aviso.** Al terminar no existe `estado-nuevo`. Si la línea `leido` cambió o no había, el programa escribe `estado` de nuevo con ella al día y los mismos problemas que tenía, también a través de `CARPETA/.estado-nuevo`. Si nada cambió, no toca `estado`. Fuera de este caso nunca toca `estado`.
16. **Si no puede guardar.** Si falla algún paso de las reglas 14 o 15, termina igual que si hubiera podido, con el mismo aviso y el mismo código, sin dejar archivos incompletos. Es mejor repetir un aviso que perderlo.
17. **El aviso.** Es texto UTF-8 con la forma exacta de «El aviso», y nunca pasa de 4.096 bytes.
18. Termina en menos de 1 segundo con 100 usuarios, 500 llaves y 10.000 líneas nuevas en REGISTRO, y en menos de 5 segundos con 5.000 llaves y 300.000 líneas nuevas. Con más que eso no se cae ni se cuelga. No deja otros archivos en CARPETA.
19. Mide 8.192 bytes o menos.

## Permisos

- Escucha: nada
- Se conecta: nada
- Lee: {2}, {3}/, {4}/, {5}/, {6}, {6}.1
- Escribe: {1}/
- Procesos: no

## Los archivos

Un USUARIO tiene de 1 a 32 caracteres, todos letras sin tilde, números o `_`, `.`, `-`, y no es `.` ni `..`. Donde se lee una carpeta, lo que tenga otro nombre se ignora.

- **Usuarios.** PASSWD y `CARPETA/usuarios.txt`. La revisión no se puede hacer si falta alguno o no sirve.
- **Llaves.** Los archivos de llaves son `authorized_keys` y `authorized_keys2`, dentro de `.ssh`, en CASA-ROOT y en cada carpeta directa de CASAS. El USUARIO es el nombre de esa carpeta, y `root` para CASA-ROOT; que en CASAS haya una carpeta `root` da igual. Uno que no existe se salta. Si el sistema niega por permisos entrar a la carpeta de un usuario o a su `.ssh`, cada uno de sus dos archivos de llaves cuenta como que existe y no sirve. La revisión no se puede hacer si `CARPETA/llaves.txt` falta o no sirve, o si CASAS no existe o no se puede leer. Que falte CASA-ROOT no es un problema. Es dueña de `llave` y de `ilegible`.
- **Crontabs.** Los archivos de CRON y los de `CARPETA/crontabs/`. La revisión no se puede hacer si una de las dos carpetas falta o no se puede leer.
- **Accesos.** REGISTRO, `REGISTRO.1` y `CARPETA/ignorados.txt`. La revisión no se puede hacer si REGISTRO no existe o no se puede leer. Si `ignorados.txt` no existe o no sirve, no se ignora a nadie. Que falte `REGISTRO.1` no es un problema.
- **`CARPETA/estado`.** Reglas 10 y 11.

En `usuarios.txt`, `llaves.txt` e `ignorados.txt`, y en los archivos de llaves, se ignoran los espacios, las tabulaciones y los `\r` al principio y al final de cada línea, las líneas vacías y las que empiezan por `#`. La última línea puede no terminar en `\n`. Un archivo vacío es correcto: no autoriza nada.

- **PASSWD.** Cada línea tiene siete campos separados por `:`. El primero es el nombre y el séptimo, el programa que abre su sesión. Aquí el nombre puede traer cualquier byte y cualquier largo, también ser vacío: un nombre raro no se ignora ni daña el archivo. Solo se ignora la línea que empieza por `#`, como hace Linux. Una línea con otra cantidad de campos se ignora.
- **`usuarios.txt`.** Cada línea es `USUARIO:PROGRAMA`, con los campos primero y séptimo, como `ana:/bin/bash`. Se compara la línea entera. Aquí USUARIO también puede traer cualquier byte y cualquier largo, o ser vacío: lo único que se exige es que la línea tenga exactamente un `:`. Si no, no cumple el formato.
- **Archivos de llaves.** Cada línea que queda es una llave, tal como está, con sus opciones y su comentario. El programa no la interpreta.
- **`llaves.txt`.** Cada línea es `USUARIO ARCHIVO LLAVE`, separados por un solo espacio, con ARCHIVO `authorized_keys` o `authorized_keys2`. Por ejemplo, `ana authorized_keys ssh-ed25519 AAAAC3Nz… ana@mac`. Una línea que no sea así no cumple el formato.
- **`ignorados.txt`.** Un USUARIO por línea. Una línea que no sea así no cumple el formato.
- **REGISTRO.** Un acceso es una línea con una de estas dos formas, donde los pedazos se separan por un espacio:
  - `2026-12-27T14:03:11.123456-05:00 SERVIDOR sshd[812]: Accepted publickey for ana from 100.64.0.7 port 51022 ssh2: …`
  - `Dec 27 14:03:11 SERVIDOR sshd[812]: Accepted password for ana from 100.64.0.7 port 51022 ssh2`, y si el día tiene un dígito hay dos espacios antes de él.

  El nombre del programa puede ser `sshd` o `sshd-session`, con un número entre corchetes. Después de `Accepted` va el MÉTODO, de 1 a 32 letras, números, `-` o `/`; después de `for`, el USUARIO; después de `from`, la IP, de 2 a 45 caracteres, que son dígitos hexadecimales, `.` o `:`; después de `port`, un número y un espacio o el fin de la línea. La HORA es `HH:MM`, tal como está en la línea. Las demás líneas se ignoran, también las que traen ese texto en otro lugar. Una línea de más de 4.096 bytes se ignora.

## Los problemas

FINAL son los últimos 40 bytes de la llave, o toda si es más corta, y cada byte que no esté entre el espacio y `~` se cambia por `?`. PROGRAMA es el séptimo campo de PASSWD, y en los problemas `usuario`, USUARIO es el primero. En `estado` van completos, con cualquier byte; una línea `usuario` tiene exactamente un `:`. En el texto van los primeros 60 bytes de PROGRAMA y los primeros 32 de USUARIO, cada uno cambiado por `?` si no está entre el espacio y `~`; si USUARIO está vacío, es `?`. REVISIÓN es `usuarios`, `llaves`, `crontabs` o `accesos`; en el aviso, LA REVISIÓN es `los usuarios`, `las llaves SSH`, `los crontabs` o `los accesos`.

| Línea en `estado` | Texto si es nuevo o sigue | Texto si se resolvió |
|---|---|---|
| `sin-ver REVISIÓN` | `No pude revisar LA REVISIÓN: faltan sus datos, no se entienden o no tengo permiso para leerlos.` | `Ya puedo revisar LA REVISIÓN.` |
| `usuario USUARIO:PROGRAMA` | `Usuario sin autorizar: USUARIO puede abrir sesión con «PROGRAMA».` | `USUARIO cambió de programa, ya no puede entrar o está autorizado.` |
| `llave USUARIO ARCHIVO LLAVE` | `Llave SSH sin autorizar para entrar como USUARIO, en ARCHIVO. Termina en «FINAL».` | `La llave de USUARIO que termina en «FINAL» cambió, ya no está o está autorizada.` |
| `ilegible USUARIO ARCHIVO` | `No pude leer las llaves de USUARIO, en ARCHIVO: no sé quién puede entrar.` | `Ya puedo leer las llaves de USUARIO, en ARCHIVO.` |
| `crontab USUARIO` | `El crontab de USUARIO es nuevo, cambió o no se pudo leer. Para verlo: sudo crontab -l -u USUARIO` | `El crontab de USUARIO ya no tiene nada sin autorizar.` |

## El aviso

La primera línea depende de cuántos problemas hay ahora, sumando los nuevos y los que siguen: `HORNET: hay 1 problema` o `HORNET: hay N problemas`. Si no hay ninguno, es `HORNET: entraron por SSH` cuando hay accesos que mostrar y `HORNET: todo en orden` cuando no.

Después van hasta cuatro grupos, en este orden: `Accesos:`, `Nuevo:`, `Sigue:` y `Resuelto:`. Un grupo vacío no sale. Cada grupo es una línea vacía, su título y sus líneas, que empiezan por `- `. Todas las líneas terminan en `\n`, también la última.

- `Accesos:` tiene una línea `- HORA USUARIO desde IP (MÉTODO)` por acceso, en el orden de REGISTRO. Muestra los 8 primeros, y si hay más agrega la línea `- … y N más`, donde N es cuántos faltaron. Esos no se muestran después.
- `Nuevo:` muestra hasta 8 problemas, `Sigue:` hasta 4 y `Resuelto:` hasta 4, cada uno con el texto de la tabla. Si hay más, muestra los primeros y agrega la misma línea `- … y N más`.
- En `Nuevo:` y `Sigue:` van por tipo, en el orden de la tabla «Los problemas». Los `sin-ver` van en el orden usuarios, llaves, crontabs, accesos. Los `usuario`, en el orden de PASSWD. Los demás, por USUARIO, comparando byte a byte; dentro de cada uno, `authorized_keys` antes que `authorized_keys2`, y las llaves en el orden de su archivo.
- En `Resuelto:` van en el orden en que están en `estado`.

Ejemplo, con `estado` que traía `leido 1311 2048` y `crontab ana`:

```
HORNET: hay 1 problema

Accesos:
- 14:03 beto desde 100.64.0.7 (publickey)

Nuevo:
- Llave SSH sin autorizar para entrar como root, en authorized_keys. Termina en «AAAAIPq5Zt3xQ7kLm9vT2pRw8 nadie@servidor».

Resuelto:
- El crontab de ana ya no tiene nada sin autorizar.
```
