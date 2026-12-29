# Contrato: el comando hornet

Programa de terminal para ver cómo está Hornet y cambiar lo que permite. Hornet son cuatro revisiones que corren solas cada cierto tiempo; cada una guarda sus archivos en una carpeta. Este comando solo lee y cambia esos archivos. No ejecuta comandos, no se conecta a nada y no hace las revisiones.

## Uso

    hornet [BASE] ORDEN [DATOS]

BASE es la carpeta de Hornet. Si el primer argumento empieza por `/`, es BASE; si no, BASE es `/var/lib/hornet` y ORDEN es el primero. Por ejemplo, `hornet estado` y `hornet /var/lib/hornet permitir puerto 8080`. Sin ORDEN, hace `ayuda`.

## Reglas

1. **Cómo termina.** Sale con código 0 si hizo lo pedido, con 1 si no pudo y con 2 si la orden está mal escrita. Lo que muestra va en la salida, y los errores, en la salida de errores. Con código 1 o 2 no escribe nada en la salida y no cambia ningún archivo. Si no puede escribir en la salida, sale con código 1; si ya había cambiado un archivo, el cambio queda hecho.
2. **Orden mal escrita.** Es una ORDEN que no está en «Las órdenes», con otra cantidad de datos o con un dato que no cumple su forma. El error es `hornet: no entiendo esa orden. Mira: hornet ayuda`.
3. **BASE.** Todas las órdenes menos `ayuda` necesitan que BASE sea una carpeta que existe. Si no, sale con código 1 y el error es `hornet: no existe la carpeta BASE`, con BASE tal como se usó. La orden se revisa antes que la carpeta.
4. **`permitir`.** Agrega una línea al final del archivo que dice la tabla «Lo permitido». Si ya hay una línea igual, no cambia el archivo y responde `Ya estaba permitido: TIPO VALOR`. Si no, responde `Permitido: TIPO VALOR`.
5. **`quitar`.** Quita todas las líneas iguales a esa. Si no hay ninguna, no cambia el archivo y sale con código 1; el error es `hornet: no estaba permitido: TIPO VALOR`. Si las quita, responde `Quitado: TIPO VALOR`.
6. **`limite`.** Cambia el límite en `BASE/recursos/limites.txt`, donde las líneas son `cpu N`, `ram N M`, `disco N M` y `conexiones N`. Si hay una línea de ese límite, la reemplaza en su mismo lugar; si hay varias, reemplaza la primera y quita las otras; si no hay, la agrega al final. Responde `Límite cambiado: LÍNEA`, con la línea nueva.
7. **Cambiar un archivo.** Las demás líneas quedan byte a byte como estaban, con sus comentarios y su orden. Si el archivo no existe, lo crea con permisos 0644; si existe, conserva sus permisos. El archivo nuevo queda a nombre de quien corre el comando. No crea carpetas: si falta la carpeta del archivo, es una falla de esta regla, salvo en `quitar`, donde no hay nada que quitar y el error es el de la regla 5. Si la última línea no terminaba en `\n`, se lo agrega antes de escribir más. Escribe primero un archivo con el mismo nombre y `.nuevo` al final, en la misma carpeta, y lo renombra, para que nunca se vea a medias. Si ya había un `.nuevo`, lo reemplaza. Si algo falla, el archivo queda como estaba, no queda el `.nuevo`, sale con código 1 y el error es `hornet: no pude cambiar ARCHIVO`, con la ruta que empieza por BASE.
8. **Comparar líneas.** Una línea es igual a otra si lo es después de quitarle los espacios, las tabulaciones y los `\r` del principio y del final. Las que empiezan por `#` son comentarios y no cuentan. Una línea de un límite es la que, sin lo de los extremos, empieza por su nombre y un espacio.
9. **Archivos grandes.** Un archivo de más de 1.048.576 bytes, o que no es un archivo normal, no se puede leer. Un archivo no existe solo si el sistema dice que no existe; cualquier otra falla al abrirlo o leerlo es que no se puede leer. En `permitir`, `quitar` y `limite` eso es la falla de la regla 7.
10. **`estado`.** Muestra las cuatro revisiones como dice «Lo que muestra». Nunca cambia nada.
11. **`permitidos`.** Muestra todo lo permitido y los límites, como dice «Lo que muestra». Nunca cambia nada.
12. **Bytes raros.** Al mostrar una línea de un archivo, cada byte menor que 32 y el 127 se cambian por `?`, y una línea de más de 200 bytes se corta en los primeros 200 y se le agrega `…`.
13. Solo toca archivos dentro de BASE. Termina en menos de 1 segundo.
14. Mide 8.192 bytes o menos.

## Permisos

- Escucha: nada
- Se conecta: nada
- Lee: nada
- Escribe: {1}/, /var/lib/hornet/
- Procesos: no

## Las órdenes

- `ayuda`, sin datos.
- `estado`, sin datos.
- `permitidos`, sin datos.
- `permitir TIPO VALOR` y `quitar TIPO VALOR`.
- `limite cpu N`, con N de 1 a 100000; `limite conexiones N`, con N de 0 a 1000000; `limite ram N M` y `limite disco N M`, con N y M de 0 a 100 y N menor o igual que M. Todos los números van sin ceros delante.

## Lo permitido

| TIPO | VALOR | Archivo dentro de BASE | Línea |
|---|---|---|---|
| `puerto` | de 1 a 65535 sin ceros delante | `servicios/permitidos.txt` | `VALOR` |
| `proceso` | de 1 a 15 letras sin tilde, números, `.`, `_`, `-` o `?` | `recursos/limites.txt` | `ignora VALOR` |
| `acceso` | un usuario: de 1 a 32 letras sin tilde, números, `.`, `_` o `-` | `entradas/ignorados.txt` | `VALOR` |
| `contenedor` | de 1 a 128 letras sin tilde, números, `.`, `_` o `-` | `archivos/permitidos.txt` | `contenedor VALOR` |
| `extension` | de 1 a 16 letras sin tilde o números | `archivos/permitidos.txt` | `extension VALOR` |
| `suid` | de 2 a 4096 caracteres entre `!` y `~`, y empieza por `/` | `archivos/permitidos.txt` | `suid VALOR` |

## Lo que muestra

`ayuda` muestra exactamente:

```
hornet estado                      cómo está cada revisión
hornet permitidos                  lo que está permitido y los límites
hornet permitir TIPO VALOR         permitir algo
hornet quitar TIPO VALOR           dejar de permitirlo
hornet limite cpu N                avisar si un proceso pasa de N%
hornet limite ram N M              avisar si la RAM pasa de N%, y crítico si pasa de M%
hornet limite disco N M            lo mismo con el disco
hornet limite conexiones N         avisar si un proceso pasa de N conexiones

TIPO: puerto, proceso, acceso, contenedor, extension o suid
Los cambios valen desde la próxima revisión.
```

`estado` muestra una parte por revisión, en este orden, separadas por una línea vacía. Las carpetas y sus títulos son `servicios`, `Servicios y puertos`; `recursos`, `Procesos y recursos`; `entradas`, `Quién puede entrar`; y `archivos`, `Archivos sospechosos`.

- Los problemas son las líneas de `estado`, el archivo de esa carpeta, que no están vacías ni empiezan por `leido `.
- La primera línea de la parte es `TÍTULO: ` y, según el caso: `todo en orden` si no hay problemas; `1 problema` o `N problemas` si los hay; `sin avisos todavía` si `estado` no existe; o `no pude leer su estado` si existe y no se puede leer.
- Después va una línea por problema, que es `- ` y la línea del archivo, en el mismo orden. Muestra hasta 20; si hay más, agrega `- … y N más`, donde N es cuántos faltaron.

`permitidos` muestra una línea por cada cosa permitida, `TIPO VALOR`, en el orden de la tabla «Lo permitido» y, dentro de cada tipo, en el de su archivo. Solo cuentan las líneas que, sin lo de los extremos, tienen exactamente la forma de la tabla; las repetidas salen una vez. Después van los cuatro límites: `limite cpu N`, `limite ram N M`, `limite disco N M` y `limite conexiones N`, tomados de la primera línea de cada uno que, sin lo de los extremos, tenga buena forma; si no hay, valen 150, 80 y 90, 85 y 90, y 50. Un archivo que no existe está vacío. Si alguno existe y no se puede leer, sale con código 1 y el error es `hornet: no pude leer ARCHIVO`, con la ruta que empieza por BASE.

Todas las líneas de la salida y de los errores terminan en `\n`.
